package dev.quantumguard.pqclab;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.factories.DefaultJWSVerifierFactory;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import dev.quantumguard.pqclab.jose.B64;
import dev.quantumguard.pqclab.jose.Jwk;
import dev.quantumguard.pqclab.jose.Jws;
import dev.quantumguard.pqclab.jose.JwsAlgorithm;
import dev.quantumguard.pqclab.jose.SigningKey;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.Security;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Map;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * Our JOSE code against independent implementations: Nimbus JOSE+JWT for the classical algorithms (both
 * directions, keys exchanged only as JWK JSON), Bouncy Castle for ML-DSA (FIPS 204, both directions).
 */
class InteropTest {
    static final byte[] PAYLOAD = "{\"sub\":\"alice\"}".getBytes(StandardCharsets.UTF_8);

    @BeforeAll
    static void bc() {
        Security.addProvider(new BouncyCastleProvider());
    }

    private static JWK nimbusJwk(SigningKey k) throws Exception {
        return JWK.parse(Map.copyOf(Jwk.toJwk(k.verificationKey())));
    }

    @ParameterizedTest
    @EnumSource(value = JwsAlgorithm.class, names = {"RS256", "PS256", "ES256", "EDDSA"})
    void nimbusVerifiesOurTokensFromOurJwks(JwsAlgorithm alg) throws Exception {
        SigningKey k = new SigningKey("our-" + alg, alg, alg.generateKeyPair());
        JWSObject obj = JWSObject.parse(Jws.signCompact(k, PAYLOAD));
        JWK jwk = nimbusJwk(k);
        var verifier = switch (alg) {
            case RS256, PS256 -> new RSASSAVerifier(jwk.toRSAKey());
            case ES256 -> new ECDSAVerifier(jwk.toECKey());
            default -> new Ed25519Verifier(jwk.toOctetKeyPair());
        };
        assertThat(obj.verify(verifier)).isTrue();
        assertThat(obj.getHeader().getAlgorithm().getName()).isEqualTo(alg.joseName());
    }

    @ParameterizedTest
    @EnumSource(value = JwsAlgorithm.class, names = {"RS256", "PS256", "ES256", "EDDSA"})
    void weVerifyNimbusTokensUsingOnlyItsPublicJwk(JwsAlgorithm alg) throws Exception {
        JWK nimbusKey;
        JWSSigner signer;
        switch (alg) {
            case RS256, PS256 -> {
                var k = new RSAKeyGenerator(2048).keyID("nimbus").generate();
                nimbusKey = k;
                signer = new RSASSASigner(k);
            }
            case ES256 -> {
                var k = new ECKeyGenerator(Curve.P_256).keyID("nimbus").generate();
                nimbusKey = k;
                signer = new ECDSASigner(k);
            }
            default -> {
                var k = new OctetKeyPairGenerator(Curve.Ed25519).keyID("nimbus").generate();
                nimbusKey = k;
                signer = new Ed25519Signer(k);
            }
        }
        var obj = new JWSObject(new JWSHeader.Builder(JWSAlgorithm.parse(alg.joseName())).keyID("nimbus").build(),
                new Payload(PAYLOAD));
        obj.sign(signer);
        Map<String, Object> pub = new java.util.HashMap<>(nimbusKey.toPublicJWK().toJSONObject());
        pub.put("alg", alg.joseName());
        var ours = Jwk.fromJwk(pub);
        assertThat(Jws.verify(ours, Jws.parse(obj.serialize()).parts().get(0))).isTrue();
    }

    @ParameterizedTest
    @EnumSource(value = JwsAlgorithm.class, names = {"ML_DSA_44", "ML_DSA_65", "ML_DSA_87"})
    void bouncyCastleVerifiesJdkMlDsaTokensFromTheAkpJwk(JwsAlgorithm alg) throws Exception {
        SigningKey k = new SigningKey("jdk", alg, alg.generateKeyPair());
        String token = Jws.signCompact(k, PAYLOAD);
        // rebuild the key in BC from the published JWK alone (raw FIPS 204 key, wrapped by our SPKI code)
        var fromJwk = Jwk.fromJwk(Jwk.toJwk(k.verificationKey()));
        var bcKey = KeyFactory.getInstance("ML-DSA", "BC").generatePublic(
                new X509EncodedKeySpec(fromJwk.publicKey().getEncoded()));
        String[] p = token.split("\\.");
        Signature bc = Signature.getInstance(alg.joseName(), "BC");
        bc.initVerify(bcKey);
        bc.update((p[0] + "." + p[1]).getBytes(StandardCharsets.US_ASCII));
        assertThat(bc.verify(B64.dec(p[2]))).isTrue();
    }

    @ParameterizedTest
    @EnumSource(value = JwsAlgorithm.class, names = {"ML_DSA_44", "ML_DSA_65", "ML_DSA_87"})
    void jdkVerifiesBouncyCastleMlDsaSignatures(JwsAlgorithm alg) throws Exception {
        var g = java.security.KeyPairGenerator.getInstance(alg.joseName(), "BC");
        var kp = g.generateKeyPair();
        String header = B64.enc(("{\"alg\":\"" + alg.joseName() + "\",\"kid\":\"bc\"}").getBytes());
        String input = header + "." + B64.enc(PAYLOAD);
        Signature s = Signature.getInstance(alg.joseName(), "BC");
        s.initSign(kp.getPrivate());
        s.update(input.getBytes(StandardCharsets.US_ASCII));
        String token = input + "." + B64.enc(s.sign());
        var jdkKey = KeyFactory.getInstance("ML-DSA").generatePublic(new X509EncodedKeySpec(kp.getPublic().getEncoded()));
        assertThat(Jws.verify(new SigningKey.VerificationKey("bc", alg, jdkKey), Jws.parse(token).parts().get(0))).isTrue();
    }

    /** Failure case: a mainstream JOSE library (as pinned in build.gradle.kts) has no ML-DSA verifier. */
    @Test
    void nimbusCannotVerifyMlDsaTokens() throws Exception {
        SigningKey k = new SigningKey("jdk", JwsAlgorithm.ML_DSA_65, JwsAlgorithm.ML_DSA_65.generateKeyPair());
        JWSObject obj = JWSObject.parse(Jws.signCompact(k, PAYLOAD));   // parsing works: alg is just a string
        assertThat(obj.getHeader().getAlgorithm().getName()).isEqualTo("ML-DSA-65");
        assertThatThrownBy(() -> new DefaultJWSVerifierFactory().createJWSVerifier(obj.getHeader(), k.publicKey()))
                .isInstanceOf(JOSEException.class)
                .satisfies(e -> System.out.println("[failure-case] Nimbus: " + e.getMessage()));
        assertThatThrownBy(() -> JWK.parse(Map.copyOf(Jwk.toJwk(k.verificationKey()))))
                .satisfies(e -> System.out.println("[failure-case] Nimbus JWK AKP: " + e));
    }
}
