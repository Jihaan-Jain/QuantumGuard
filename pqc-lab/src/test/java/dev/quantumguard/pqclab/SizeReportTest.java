package dev.quantumguard.pqclab;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.quantumguard.pqclab.jose.Jwk;
import dev.quantumguard.pqclab.jose.Jws;
import dev.quantumguard.pqclab.jose.JwsAlgorithm;
import dev.quantumguard.pqclab.jose.SigningKey;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Sizes that matter on the wire, measured on real tokens with the claims the lab service issues. */
class SizeReportTest {
    static final byte[] CLAIMS = ("{\"iss\":\"https://pqc-lab.local\",\"sub\":\"alice\",\"iat\":1798761600,"
            + "\"nbf\":1798761600,\"exp\":1798762500,\"jti\":\"3f1c2a9e-5b7d-4e21-9c0a-6d8f1b2e4a77\"}")
            .getBytes(StandardCharsets.UTF_8);

    @Test
    void wireSizes() throws Exception {
        var json = new ObjectMapper();
        System.out.println("[sizes] alg | signature bytes | compact JWT chars | public JWK chars");
        int rs256 = 0;
        int ml65 = 0;
        for (JwsAlgorithm a : JwsAlgorithm.values()) {
            var k = new SigningKey("kid-0001", a, a.generateKeyPair());
            String token = Jws.signCompact(k, CLAIMS);
            int sig = Jws.parse(token).parts().get(0).signature().length;
            int jwk = json.writeValueAsString(Jwk.toJwk(k.verificationKey())).length();
            System.out.printf("[sizes] %s | %d | %d | %d%n", a.joseName(), sig, token.length(), jwk);
            if (a == JwsAlgorithm.RS256) {
                rs256 = token.length();
            }
            if (a == JwsAlgorithm.ML_DSA_65) {
                ml65 = token.length();
            }
        }
        var rsa = new SigningKey("kid-0001", JwsAlgorithm.RS256, JwsAlgorithm.RS256.generateKeyPair());
        var ml = new SigningKey("kid-0002", JwsAlgorithm.ML_DSA_65, JwsAlgorithm.ML_DSA_65.generateKeyPair());
        int hybrid = Jws.signGeneral(List.of(rsa, ml), CLAIMS).length();
        System.out.printf("[sizes] hybrid RS256+ML-DSA-65 (JWS JSON) | - | %d | -%n", hybrid);
        // RFC 6265 §6.1: user agents need only support 4096 bytes per cookie
        assertThat(rs256).isLessThan(4096);
        assertThat(ml65).isGreaterThan(4096);
        assertThat(hybrid).isGreaterThan(ml65);
    }
}
