package dev.quantumguard.pqclab.jose;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Signing keys on disk, one JSON file per key, private key encrypted at rest.
 *
 * <ul>
 *   <li>Key-encryption key: PBKDF2-HMAC-SHA256, 600,000 iterations (OWASP 2023), random 16-byte salt per store.</li>
 *   <li>Each private key: PKCS#8 under AES-256-GCM, fresh 12-byte IV, AAD = kid|alg, so a file cannot be swapped
 *       onto another key id or algorithm without failing authentication.</li>
 *   <li>A retired key is rewritten WITHOUT its private part: it can still verify, never sign again.</li>
 *   <li>Files are written to a temp file then moved atomically, with owner-only permissions on POSIX systems.</li>
 * </ul>
 *
 * This is the lab's stand-in for a KMS or HSM: the private key still lives in this process's memory while in use.
 */
public final class EncryptedKeyStore {
    public static final int ITERATIONS = 600_000;
    private static final Pattern KID = Pattern.compile("[A-Za-z0-9_-]{43}");   // RFC 7638 SHA-256 thumbprint
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final ObjectMapper JSON = new ObjectMapper();

    public record Stored(SigningKey key, boolean canSign, Instant created, Instant retired) {
    }

    private final Path dir;
    private final SecretKey kek;

    public EncryptedKeyStore(Path dir, char[] password) {
        if (password == null || password.length < 12) {
            throw new IllegalArgumentException("key store password must be at least 12 characters");
        }
        this.dir = dir;
        try {
            Files.createDirectories(dir);
            restrict(dir, "rwx------");
            Path meta = dir.resolve("store.json");
            byte[] salt;
            if (Files.exists(meta)) {
                Map<?, ?> m = JSON.readValue(meta.toFile(), Map.class);
                if (!"PBKDF2WithHmacSHA256".equals(m.get("kdf")) || !Integer.valueOf(ITERATIONS).equals(m.get("iterations"))) {
                    throw new IllegalStateException("unsupported key store format in " + meta);
                }
                salt = B64.dec((String) m.get("salt"));
            } else {
                salt = new byte[16];
                RANDOM.nextBytes(salt);
                write(meta, Map.of("version", 1, "kdf", "PBKDF2WithHmacSHA256", "iterations", ITERATIONS, "salt", B64.enc(salt)));
            }
            PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, 256);
            try {
                kek = new SecretKeySpec(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded(), "AES");
            } finally {
                spec.clearPassword();
            }
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("cannot open key store " + dir, e);
        }
    }

    public void save(SigningKey key, Instant created, Instant retired) {
        requireKid(key.kid());
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("kid", key.kid());
        m.put("alg", key.alg().joseName());
        m.put("created", created.toString());
        m.put("retired", retired == null ? null : retired.toString());
        m.put("jwk", Jwk.toJwk(key.verificationKey()));
        if (retired == null) {
            byte[] pkcs8 = key.keyPair().getPrivate().getEncoded();
            try {
                byte[] iv = new byte[12];
                RANDOM.nextBytes(iv);
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.ENCRYPT_MODE, kek, new GCMParameterSpec(128, iv));
                c.updateAAD(aad(key));
                m.put("private", Map.of("iv", B64.enc(iv), "ct", B64.enc(c.doFinal(pkcs8))));
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException(e);
            } finally {
                Arrays.fill(pkcs8, (byte) 0);
            }
        }
        try {
            write(dir.resolve(key.kid() + ".json"), m);
        } catch (IOException e) {
            throw new IllegalStateException("cannot write key " + key.kid(), e);
        }
    }

    public void delete(String kid) {
        requireKid(kid);
        try {
            Files.deleteIfExists(dir.resolve(kid + ".json"));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Every key in the store. Fails loudly on a wrong password, a tampered file, or a key whose kid is not its thumbprint. */
    public List<Stored> loadAll() {
        List<Stored> out = new ArrayList<>();
        try (var files = Files.list(dir)) {
            for (Path p : files.filter(f -> KID.matcher(f.getFileName().toString().replace(".json", "")).matches()).sorted().toList()) {
                out.add(load(p));
            }
        } catch (IOException e) {
            throw new IllegalStateException("cannot read key store " + dir, e);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private Stored load(Path p) throws IOException {
        Map<String, Object> m = JSON.readValue(p.toFile(), Map.class);
        Map<String, Object> jwk = (Map<String, Object>) m.get("jwk");
        String kid = (String) m.get("kid");
        if (!p.getFileName().toString().equals(kid + ".json") || !kid.equals(Jwk.thumbprint(jwk))) {
            throw new IllegalStateException(p + ": kid is not the RFC 7638 thumbprint of the stored public key");
        }
        SigningKey.VerificationKey vk = Jwk.fromJwk(jwk);
        if (!vk.alg().joseName().equals(m.get("alg"))) {
            throw new IllegalStateException(p + ": alg does not match the stored key");
        }
        Instant created = Instant.parse((String) m.get("created"));
        Instant retired = m.get("retired") == null ? null : Instant.parse((String) m.get("retired"));
        Map<String, Object> enc = (Map<String, Object>) m.get("private");
        PrivateKey priv = null;
        if (enc != null) {
            SigningKey probe = new SigningKey(kid, vk.alg(), new KeyPair(vk.publicKey(), null));
            byte[] pkcs8 = null;
            try {
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.DECRYPT_MODE, kek, new GCMParameterSpec(128, B64.dec((String) enc.get("iv"))));
                c.updateAAD(aad(probe));
                pkcs8 = c.doFinal(B64.dec((String) enc.get("ct")));
                priv = KeyFactory.getInstance(vk.alg().keyAlgorithm()).generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException(p + ": cannot decrypt private key (wrong password or tampered file)", e);
            } finally {
                if (pkcs8 != null) {
                    Arrays.fill(pkcs8, (byte) 0);
                }
            }
        }
        SigningKey key = new SigningKey(kid, vk.alg(), new KeyPair(vk.publicKey(), priv));
        if (priv != null && !pairMatches(key)) {
            // RFC 9964 §7.4: mismatched public/private parameters can lead to key compromise; never sign with them
            throw new IllegalStateException(p + ": private key does not match the stored public key");
        }
        return new Stored(key, priv != null, created, retired);
    }

    static boolean pairMatches(SigningKey key) {
        byte[] probe = "qg-lab key pair consistency probe".getBytes(StandardCharsets.US_ASCII);
        try {
            var s = key.alg().newSignature();
            s.initSign(key.keyPair().getPrivate());
            s.update(probe);
            byte[] sig = s.sign();
            var v = key.alg().newSignature();
            v.initVerify(key.publicKey());
            v.update(probe);
            return v.verify(sig);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static byte[] aad(SigningKey key) {
        return (key.kid() + "|" + key.alg().joseName()).getBytes(StandardCharsets.US_ASCII);
    }

    private static void requireKid(String kid) {
        if (!KID.matcher(kid).matches()) {
            throw new IllegalArgumentException("kid must be an RFC 7638 thumbprint");    // also blocks path traversal
        }
    }

    private void write(Path target, Object value) throws IOException {
        Path tmp = Files.createTempFile(dir, ".tmp-", ".json");
        try {
            restrict(tmp, "rw-------");
            Files.write(tmp, JSON.writerWithDefaultPrettyPrinter().writeValueAsBytes(value));
            try {
                Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static void restrict(Path p, String perms) throws IOException {
        try {
            Files.setPosixFilePermissions(p, PosixFilePermissions.fromString(perms));
        } catch (UnsupportedOperationException e) {
            // non-POSIX file system: rely on the directory's ACLs
        }
    }
}
