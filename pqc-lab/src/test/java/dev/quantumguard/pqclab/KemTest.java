package dev.quantumguard.pqclab;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.quantumguard.pqclab.kem.HybridKem;
import dev.quantumguard.pqclab.kem.HybridKem.Envelope;
import dev.quantumguard.pqclab.kem.HybridKem.RecipientKeys;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.KeyGenerator;
import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.spec.KEMExtractSpec;
import org.bouncycastle.jcajce.spec.KEMGenerateSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class KemTest {
    static final byte[] MSG = "card 4111-1111-1111-1111 exp 12/29".getBytes(StandardCharsets.UTF_8);
    static final byte[] AAD = "tenant=acme;v=1".getBytes(StandardCharsets.UTF_8);

    @BeforeAll
    static void bc() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @Test
    void sealAndOpen() throws Exception {
        RecipientKeys k = RecipientKeys.generate();
        Envelope e = HybridKem.seal(k.x25519().getPublic(), k.mlKem().getPublic(), MSG, AAD);
        assertThat(HybridKem.open(k, e, AAD)).isEqualTo(MSG);
        assertThat(e.mlKemEncapsulation()).hasSize(1088);     // FIPS 203 ML-KEM-768 ciphertext
        assertThat(e.x25519Encapsulation()).hasSize(32);
        System.out.printf("[kem-sizes] hybrid envelope overhead: %d bytes (RSA-3072 OAEP wrap: 384 + iv 12 + tag 16)%n",
                e.overheadBytes());
    }

    @Test
    void everyPartIsAuthenticated() throws Exception {
        RecipientKeys k = RecipientKeys.generate();
        Envelope e = HybridKem.seal(k.x25519().getPublic(), k.mlKem().getPublic(), MSG, AAD);
        byte[] ctM = e.mlKemEncapsulation().clone();
        ctM[100] ^= 1;
        assertThatThrownBy(() -> HybridKem.open(k, new Envelope(e.x25519Encapsulation(), ctM, e.iv(), e.ciphertext()), AAD))
                .isInstanceOf(AEADBadTagException.class);     // ML-KEM implicit rejection -> wrong key -> tag fails
        byte[] ctX = e.x25519Encapsulation().clone();
        ctX[0] ^= 1;
        assertThatThrownBy(() -> HybridKem.open(k, new Envelope(ctX, e.mlKemEncapsulation(), e.iv(), e.ciphertext()), AAD))
                .isInstanceOf(java.security.GeneralSecurityException.class);
        assertThatThrownBy(() -> HybridKem.open(k, e, "tenant=evil".getBytes()))
                .isInstanceOf(AEADBadTagException.class);
    }

    /**
     * The point of hybrid: an attacker who fully breaks ONE component (here: holds its private key, as a
     * quantum computer would for X25519) still cannot open the envelope.
     */
    @Test
    void breakingOneComponentIsNotEnough() throws Exception {
        RecipientKeys victim = RecipientKeys.generate();
        Envelope e = HybridKem.seal(victim.x25519().getPublic(), victim.mlKem().getPublic(), MSG, AAD);
        RecipientKeys attackerOwnMlKem = RecipientKeys.generate();

        // "quantum attacker": has the victim's X25519 private key, not the ML-KEM one
        assertThatThrownBy(() -> HybridKem.open(victim.x25519().getPrivate(), victim.x25519().getPublic(),
                attackerOwnMlKem.mlKem().getPrivate(), e, AAD)).isInstanceOf(AEADBadTagException.class);
        // "ML-KEM is broken" attacker: has the ML-KEM private key, not the X25519 one
        assertThatThrownBy(() -> HybridKem.open(attackerOwnMlKem.x25519().getPrivate(), victim.x25519().getPublic(),
                victim.mlKem().getPrivate(), e, AAD)).isInstanceOf(AEADBadTagException.class);
    }

    @ParameterizedTest
    @CsvSource({"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"})
    void jdkAndBouncyCastleAgreeOnMlKemSecretsBothWays(String param) throws Exception {
        // JDK key pair, BC encapsulates (key exchanged as X.509 bytes), JDK decapsulates
        var jdk = KeyPairGenerator.getInstance(param).generateKeyPair();
        var bcPub = KeyFactory.getInstance("ML-KEM", "BC").generatePublic(new X509EncodedKeySpec(jdk.getPublic().getEncoded()));
        KeyGenerator g = KeyGenerator.getInstance("ML-KEM", "BC");
        // BC runs a KDF over the secret by default; withNoKdf() compares the raw FIPS 203 shared secret
        g.init(new KEMGenerateSpec.Builder(bcPub, "AES", 256).withNoKdf().build());
        var bcSecret = (SecretKeyWithEncapsulation) g.generateKey();
        var jdkSecret = KEM.getInstance("ML-KEM").newDecapsulator(jdk.getPrivate()).decapsulate(bcSecret.getEncapsulation());
        assertThat(jdkSecret.getEncoded()).isEqualTo(bcSecret.getEncoded());

        // BC key pair, JDK encapsulates, BC decapsulates (private key exchanged as PKCS#8)
        var bcPair = KeyPairGenerator.getInstance(param, "BC").generateKeyPair();
        var jdkPub = KeyFactory.getInstance("ML-KEM").generatePublic(new X509EncodedKeySpec(bcPair.getPublic().getEncoded()));
        var enc = KEM.getInstance("ML-KEM").newEncapsulator(jdkPub).encapsulate();
        KeyGenerator x = KeyGenerator.getInstance("ML-KEM", "BC");
        x.init(new KEMExtractSpec.Builder(KeyFactory.getInstance("ML-KEM", "BC")
                .generatePrivate(new PKCS8EncodedKeySpec(bcPair.getPrivate().getEncoded())), enc.encapsulation(), "AES", 256)
                .withNoKdf().build());
        assertThat(x.generateKey().getEncoded()).isEqualTo(enc.key().getEncoded());
    }

    @Test
    void rsaOaepKeyWrapBaselineForComparison() throws Exception {
        var rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(3072);
        var kp = rsa.generateKeyPair();
        var aes = KeyGenerator.getInstance("AES");
        aes.init(256);
        Cipher wrap = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        wrap.init(Cipher.WRAP_MODE, kp.getPublic());
        assertThat(wrap.wrap(aes.generateKey())).hasSize(384);
    }
}
