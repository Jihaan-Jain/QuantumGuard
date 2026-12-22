package dev.quantumguard.pqclab;

import static org.assertj.core.api.Assertions.assertThat;

import dev.quantumguard.pqclab.jose.B64;
import dev.quantumguard.pqclab.jose.Jwk;
import dev.quantumguard.pqclab.jose.Jws;
import dev.quantumguard.pqclab.jose.JwsAlgorithm;
import dev.quantumguard.pqclab.jose.SigningKey;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

class JwsTest {
    static final byte[] PAYLOAD = "{\"sub\":\"alice\",\"exp\":4102444800}".getBytes(StandardCharsets.UTF_8);

    static SigningKey key(JwsAlgorithm alg) {
        return new SigningKey("k-" + alg.joseName(), alg, alg.generateKeyPair());
    }

    @ParameterizedTest
    @EnumSource(JwsAlgorithm.class)
    void compactRoundTripAndTamperDetection(JwsAlgorithm alg) {
        SigningKey k = key(alg);
        String token = Jws.signCompact(k, PAYLOAD);
        Jws.Parsed p = Jws.parse(token);
        assertThat(p.parts().get(0).header()).containsEntry("alg", alg.joseName());
        assertThat(Jws.verify(k.verificationKey(), p.parts().get(0))).isTrue();

        String[] parts = token.split("\\.");
        String forged = parts[0] + "." + B64.enc("{\"sub\":\"mallory\",\"exp\":4102444800}".getBytes()) + "." + parts[2];
        assertThat(Jws.verify(k.verificationKey(), Jws.parse(forged).parts().get(0))).isFalse();

        SigningKey other = key(alg);   // same algorithm, different key
        assertThat(Jws.verify(other.verificationKey(), p.parts().get(0))).isFalse();
    }

    @ParameterizedTest
    @EnumSource(JwsAlgorithm.class)
    void jwkRoundTripPreservesTheKey(JwsAlgorithm alg) {
        SigningKey k = key(alg);
        var imported = Jwk.fromJwk(Jwk.toJwk(k.verificationKey()));
        assertThat(imported.alg()).isEqualTo(alg);
        assertThat(imported.publicKey().getEncoded()).isEqualTo(k.publicKey().getEncoded());
        assertThat(Jwk.toJwk(k.verificationKey())).doesNotContainKeys("d", "p", "q", "priv");   // public only
    }

    /** FIPS 204 Table 2 sizes: raw public key (JWK "pub") and signature, in bytes. */
    @ParameterizedTest
    @CsvSource({"ML_DSA_44,1312,2420", "ML_DSA_65,1952,3309", "ML_DSA_87,2592,4627"})
    void mlDsaSizesMatchFips204(JwsAlgorithm alg, int pub, int sig) {
        SigningKey k = key(alg);
        assertThat(B64.dec((String) Jwk.toJwk(k.verificationKey()).get("pub"))).hasSize(pub);
        String token = Jws.signCompact(k, PAYLOAD);
        assertThat(B64.dec(token.split("\\.")[2])).hasSize(sig);
    }

    @Test
    void hybridIsOnePayloadWithTwoIndependentSignatures() {
        SigningKey rsa = key(JwsAlgorithm.RS256);
        SigningKey ml = key(JwsAlgorithm.ML_DSA_65);
        Jws.Parsed p = Jws.parse(Jws.signGeneral(List.of(rsa, ml), PAYLOAD));
        assertThat(p.jsonSerialization()).isTrue();
        assertThat(p.payload()).isEqualTo(PAYLOAD);
        assertThat(Jws.verify(rsa.verificationKey(), p.parts().get(0))).isTrue();
        assertThat(Jws.verify(ml.verificationKey(), p.parts().get(1))).isTrue();
    }
}
