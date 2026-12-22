package dev.quantumguard.pqclab;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.quantumguard.pqclab.jose.Jws;
import dev.quantumguard.pqclab.jose.JwsAlgorithm;
import dev.quantumguard.pqclab.jose.KeyRing;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;

/** The real embedded Tomcat, Spring Boot defaults (8 KB request headers), real HTTP. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
class LabHttpIT {
    @LocalServerPort
    int port;
    @Autowired
    KeyRing keys;
    final HttpClient http = HttpClient.newHttpClient();
    final ObjectMapper json = new ObjectMapper();

    HttpResponse<String> send(HttpRequest.Builder b) throws Exception {
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    HttpRequest.Builder req(String path) {
        return HttpRequest.newBuilder(URI.create("http://localhost:" + port + path));
    }

    HttpResponse<String> issue(String mode, String user, String pw) throws Exception {
        var b = req("/api/tokens").header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"subject\":\"alice\",\"mode\":\"" + mode + "\"}"));
        if (user != null) {
            b.header("Authorization", "Basic " + Base64.getEncoder().encodeToString((user + ":" + pw).getBytes()));
        }
        return send(b);
    }

    @Test
    void issuingNeedsTheIssuerAccountButVerifyingAndJwksArePublic() throws Exception {
        assertThat(issue("PQC", null, null).statusCode()).isEqualTo(401);
        assertThat(issue("PQC", "issuer", "wrong").statusCode()).isEqualTo(401);
        var ok = issue("PQC", "issuer", "issuer-test-pw");
        assertThat(ok.statusCode()).isEqualTo(200);
        String token = json.readTree(ok.body()).get("token").asText();

        JsonNode jwks = json.readTree(send(req("/.well-known/jwks.json").GET()).body());
        assertThat(jwks.get("keys")).anySatisfy(k -> {
            assertThat(k.get("kty").asText()).isEqualTo("AKP");
            assertThat(k.get("alg").asText()).isEqualTo("ML-DSA-65");
            assertThat(k.has("priv")).isFalse();
        });
        var me = send(req("/api/whoami").header("Authorization", "Bearer " + token).GET());
        assertThat(me.statusCode()).isEqualTo(200);
        assertThat(json.readTree(me.body()).get("signatures").get(0).asText()).isEqualTo("ML-DSA-65");
        assertThat(send(req("/api/whoami").header("Authorization", "Bearer " + token + "x").GET()).statusCode())
                .isEqualTo(401);
    }

    HttpResponse<String> rotate(String alg, String user, String pw) throws Exception {
        var b = req("/api/keys/rotate").header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"alg\":\"" + alg + "\"}"));
        if (user != null) {
            b.header("Authorization", "Basic " + Base64.getEncoder().encodeToString((user + ":" + pw).getBytes()));
        }
        return send(b);
    }

    @Test
    void rotationNeedsTheIssuerAndTokensIssuedBeforeItStillWork() throws Exception {
        String before = json.readTree(issue("PQC", "issuer", "issuer-test-pw").body()).get("token").asText();
        assertThat(rotate("ML-DSA-65", null, null).statusCode()).isEqualTo(401);
        assertThat(rotate("none", "issuer", "issuer-test-pw").statusCode()).isEqualTo(400);
        var r = rotate("ML-DSA-65", "issuer", "issuer-test-pw");
        assertThat(r.statusCode()).isEqualTo(200);
        String newKid = json.readTree(r.body()).get("kid").asText();

        String after = json.readTree(issue("PQC", "issuer", "issuer-test-pw").body()).get("token").asText();
        assertThat(Jws.parse(after).parts().getFirst().header()).containsEntry("kid", newKid);
        for (String t : new String[] {before, after}) {
            assertThat(send(req("/api/whoami").header("Authorization", "Bearer " + t).GET()).statusCode()).isEqualTo(200);
        }
        JsonNode jwks = json.readTree(send(req("/.well-known/jwks.json").GET()).body()).get("keys");
        assertThat(jwks.findValuesAsText("alg").stream().filter("ML-DSA-65"::equals).count()).isEqualTo(2);  // old + new
    }

    @Test
    void hybridTokenVerifiesButIsNotAValidBearerToken() throws Exception {
        String token = json.readTree(issue("HYBRID", "issuer", "issuer-test-pw").body()).get("token").asText();
        var r = send(req("/api/tokens/verify").header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(Map.of("token", token)))));
        JsonNode v = json.readTree(r.body());
        assertThat(v.get("valid").asBoolean()).isTrue();
        assertThat(v.get("signatures")).hasSize(2);
        // RFC 6750 b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"=". JSON has { " : , [
        assertThat(token.matches("[A-Za-z0-9\\-._~+/]+=*")).isFalse();
    }

    /** Largest claim padding that still gets through Tomcat's default header limit, per algorithm. */
    int headroom(JwsAlgorithm alg) throws Exception {
        int lo = 0, hi = 9000;
        while (lo < hi) {
            int mid = (lo + hi + 1) / 2;
            if (status(alg, mid) == 200) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        return lo;
    }

    int status(JwsAlgorithm alg, int padding) throws Exception {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", "https://pqc-lab.local");
        claims.put("sub", "alice");
        claims.put("exp", Instant.now().plusSeconds(300).getEpochSecond());
        claims.put("groups", "g".repeat(padding));   // stands in for roles/groups/scopes
        String token = Jws.signCompact(keys.forAlgorithm(alg), json.writeValueAsString(claims).getBytes(StandardCharsets.UTF_8));
        return send(req("/api/whoami").header("Authorization", "Bearer " + token).GET()).statusCode();
    }

    @Test
    void postQuantumSignaturesEatTheHeaderBudget() throws Exception {
        Map<JwsAlgorithm, Integer> room = new LinkedHashMap<>();
        for (JwsAlgorithm a : JwsAlgorithm.values()) {
            room.put(a, headroom(a));
            System.out.printf("[header-budget] %-9s max claim padding through 8 KB default: %d bytes%n",
                    a.joseName(), room.get(a));
        }
        // the same 3,000-byte claim set: accepted with RS256, rejected by Tomcat (400) with ML-DSA-65 and -87
        assertThat(status(JwsAlgorithm.RS256, 3000)).isEqualTo(200);
        assertThat(status(JwsAlgorithm.ML_DSA_65, 3000)).isEqualTo(400);
        assertThat(status(JwsAlgorithm.ML_DSA_87, 3000)).isEqualTo(400);
        assertThat(room.get(JwsAlgorithm.RS256) - room.get(JwsAlgorithm.ML_DSA_65)).isGreaterThan(2500);
    }
}
