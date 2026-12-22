package dev.quantumguard.pqclab.kem;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Hybrid KEM envelope encryption: the post-quantum replacement for "wrap an AES data key with RSA-OAEP".
 *
 * Two KEMs run side by side: DHKEM(X25519) (RFC 9180, JDK 21+) and ML-KEM-768 (FIPS 203, JDK 24+). Their shared
 * secrets are combined X-Wing style: SHA3-256(label || ss_mlkem || ss_x25519 || ct_x25519 || pk_x25519). The
 * key stays secret if EITHER component holds. This is NOT byte-compatible with the X-Wing draft, which derives
 * keys differently; it is the combiner construction, applied to the JDK's own KEMs.
 */
public final class HybridKem {
    private static final byte[] LABEL = "qg-lab hybrid x25519+ml-kem-768 v1".getBytes(StandardCharsets.US_ASCII);
    private static final SecureRandom RANDOM = new SecureRandom();

    public record RecipientKeys(KeyPair x25519, KeyPair mlKem) {
        public static RecipientKeys generate() {
            try {
                return new RecipientKeys(KeyPairGenerator.getInstance("X25519").generateKeyPair(),
                        KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair());
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("X25519 / ML-KEM-768 unavailable (ML-KEM needs JDK 24+)", e);
            }
        }
    }

    /** What travels with the message. Nothing secret in here. */
    public record Envelope(byte[] x25519Encapsulation, byte[] mlKemEncapsulation, byte[] iv, byte[] ciphertext) {
        public int overheadBytes() {
            return x25519Encapsulation.length + mlKemEncapsulation.length + iv.length + 16;   // + GCM tag
        }
    }

    private HybridKem() {
    }

    public static Envelope seal(PublicKey x25519, PublicKey mlKem, byte[] plaintext, byte[] aad)
            throws GeneralSecurityException {
        var ex = KEM.getInstance("DHKEM").newEncapsulator(x25519).encapsulate();
        var em = KEM.getInstance("ML-KEM").newEncapsulator(mlKem).encapsulate();
        SecretKey key = combine(em.key().getEncoded(), ex.key().getEncoded(), ex.encapsulation(), x25519);
        byte[] iv = new byte[12];
        RANDOM.nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        c.updateAAD(aad);
        return new Envelope(ex.encapsulation(), em.encapsulation(), iv, c.doFinal(plaintext));
    }

    public static byte[] open(RecipientKeys keys, Envelope env, byte[] aad) throws GeneralSecurityException {
        return open(keys.x25519().getPrivate(), keys.x25519().getPublic(), keys.mlKem().getPrivate(), env, aad);
    }

    public static byte[] open(PrivateKey x25519, PublicKey x25519Public, PrivateKey mlKem, Envelope env, byte[] aad)
            throws GeneralSecurityException {
        byte[] ssX = KEM.getInstance("DHKEM").newDecapsulator(x25519).decapsulate(env.x25519Encapsulation()).getEncoded();
        // ML-KEM decapsulation never fails: a tampered ciphertext yields a different (implicit-rejection) secret,
        // which then fails GCM authentication below
        byte[] ssM = KEM.getInstance("ML-KEM").newDecapsulator(mlKem).decapsulate(env.mlKemEncapsulation()).getEncoded();
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, combine(ssM, ssX, env.x25519Encapsulation(), x25519Public),
                new GCMParameterSpec(128, env.iv()));
        c.updateAAD(aad);
        return c.doFinal(env.ciphertext());
    }

    static SecretKey combine(byte[] ssMlKem, byte[] ssX25519, byte[] ctX25519, PublicKey pkX25519)
            throws GeneralSecurityException {
        var out = new ByteArrayOutputStream();
        out.writeBytes(LABEL);
        out.writeBytes(ssMlKem);
        out.writeBytes(ssX25519);
        out.writeBytes(ctX25519);
        out.writeBytes(pkX25519.getEncoded());
        return new SecretKeySpec(MessageDigest.getInstance("SHA3-256").digest(out.toByteArray()), "AES");
    }
}
