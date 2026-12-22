package dev.quantumguard.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;

/** End to end: register repo -> async scan with the real engine -> query, triage, re-scan, diff, CBOM, audit. */
class ScanFlowIT extends IntegrationTestBase {

    private String scan(UUID repo) throws Exception {
        var r = as("analyst", postJson("/api/v1/repositories/" + repo + "/scans", Map.of()))
                .andExpect(status().isAccepted())
                .andExpect(header().exists("Location"));
        String id = body(r).get("id").asText();
        assertThat(awaitScan(id).get("status").asText()).isEqualTo("COMPLETED");
        return id;
    }

    @Test
    void fullScanLifecycle() throws Exception {
        UUID repo = createRepo(uniqueName("payments"), "payments-gateway-java");
        String scanId = scan(repo);

        JsonNode scanBody = body(as("viewer", get("/api/v1/scans/" + scanId)));
        assertThat(scanBody.get("summary").get("quantum_vulnerable_main_code").asInt()).isEqualTo(11);
        assertThat(scanBody.get("engineVersion").asText()).isEqualTo("0.1.0");
        assertThat(scanBody.get("filesScanned").asInt()).isEqualTo(13);

        // filters: the three findings the engine flags for human review
        JsonNode review = body(as("viewer", get("/api/v1/scans/" + scanId + "/findings?needsReview=true")));
        assertThat(review.get("totalItems").asInt()).isEqualTo(3);

        JsonNode md5 = body(as("viewer", get("/api/v1/scans/" + scanId + "/findings")
                .param("algorithm", "MD5").param("usageKind", "ACTIVE_USAGE")));
        assertThat(md5.get("totalItems").asInt()).isEqualTo(1);
        JsonNode md5Finding = md5.get("items").get(0);
        assertThat(md5Finding.get("path").asText()).endsWith("LegacyChecksum.java");
        assertThat(md5Finding.get("triage").isNull()).isTrue();
        String findingId = md5Finding.get("id").asText();
        String findingKey = md5Finding.get("findingKey").asText();

        // CBOM served with the CycloneDX media type
        as("viewer", get("/api/v1/scans/" + scanId + "/cbom"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.parseMediaType("application/vnd.cyclonedx+json")));

        // triage: justification is mandatory for FALSE_POSITIVE / ACCEPTED_RISK
        as("analyst", putJson("/api/v1/findings/" + findingId + "/triage", Map.of("state", "ACCEPTED_RISK")))
                .andExpect(status().isBadRequest());
        JsonNode triaged = body(as("analyst", putJson("/api/v1/findings/" + findingId + "/triage",
                Map.of("state", "ACCEPTED_RISK", "comment", "legacy settlement format; retired Q3"))));
        assertThat(triaged.get("triage").get("state").asText()).isEqualTo("ACCEPTED_RISK");
        long version = triaged.get("triage").get("version").asLong();

        // optimistic concurrency: stale version is rejected
        as("analyst", putJson("/api/v1/findings/" + findingId + "/triage",
                Map.of("state", "CONFIRMED", "version", version + 5))).andExpect(status().isConflict());

        // viewers cannot triage
        as("viewer", putJson("/api/v1/findings/" + findingId + "/triage", Map.of("state", "CONFIRMED")))
                .andExpect(status().isForbidden());

        // re-scan: triage carries over by fingerprint; nothing introduced or resolved
        String second = scan(repo);
        JsonNode md5Again = body(as("viewer", get("/api/v1/scans/" + second + "/findings")
                .param("algorithm", "MD5").param("usageKind", "ACTIVE_USAGE"))).get("items").get(0);
        assertThat(md5Again.get("findingKey").asText()).isEqualTo(findingKey);
        assertThat(md5Again.get("triage").get("state").asText()).isEqualTo("ACCEPTED_RISK");

        JsonNode filtered = body(as("viewer", get("/api/v1/scans/" + second + "/findings?triage=ACCEPTED_RISK")));
        assertThat(filtered.get("totalItems").asInt()).isEqualTo(1);

        JsonNode diff = body(as("viewer", get("/api/v1/scans/" + second + "/diff")));
        assertThat(diff.get("baseScanId").asText()).isEqualTo(scanId);
        assertThat(diff.get("introduced")).isEmpty();
        assertThat(diff.get("resolved")).isEmpty();

        // first scan of a repo diffs against nothing: everything is "introduced"
        JsonNode firstDiff = body(as("viewer", get("/api/v1/scans/" + scanId + "/diff")));
        assertThat(firstDiff.get("baseScanId").isNull()).isTrue();
        assertThat(firstDiff.get("introduced").size()).isGreaterThan(20);

        // audit trail records who did what
        JsonNode audit = body(as("admin", get("/api/v1/audit?size=200")));
        assertThat(audit.get("items").findValuesAsText("action"))
                .contains("REPOSITORY_CREATED", "SCAN_REQUESTED", "FINDING_TRIAGED");
    }

    @Test
    void pythonRepoScanRecordsEngineParseErrors() throws Exception {
        UUID repo = createRepo(uniqueName("kyc"), "kyc-service-python");
        String scanId = scan(repo);
        JsonNode s = body(as("viewer", get("/api/v1/scans/" + scanId)));
        assertThat(s.get("engineErrors").get(0).get("path").asText()).isEqualTo("kyc/scripts/half_written.py");
    }

    @Test
    void ciUploadIsValidatedAllOrNothing() throws Exception {
        UUID repo = createRepo(uniqueName("upload"), "kyc-service-python");
        Map<String, Object> good = Map.of("id", "QG-0123456789ab", "rule_id", "java.jca.Cipher", "path", "A.java",
                "line", 3, "language", "java", "usage_kind", "ACTIVE_USAGE", "context", "MAIN",
                "quantum_status", "QUANTUM_VULNERABLE", "confidence", 1.0, "algorithm", "RSA");
        Map<String, Object> bad = Map.of("id", "not-a-key", "rule_id", "x", "path", "B.java", "line", 1,
                "language", "java", "usage_kind", "ACTIVE_USAGE", "context", "MAIN",
                "quantum_status", "UNKNOWN", "confidence", 0.5);
        String url = "/api/v1/repositories/" + repo + "/scans/upload";

        JsonNode err = body(as("ci", postJson(url, Map.of("report", Map.of("findings", java.util.List.of(good, bad)))))
                .andExpect(status().isBadRequest()));
        assertThat(err.get("detail").asText()).contains("findings[1].id");
        assertThat(body(as("viewer", get("/api/v1/repositories/" + repo + "/scans")))).isEmpty();

        JsonNode ok = body(as("ci", postJson(url, Map.of("report", Map.of("findings", java.util.List.of(good)))))
                .andExpect(status().isCreated()));
        assertThat(ok.get("source").asText()).isEqualTo("CI_UPLOAD");
        JsonNode findings = body(as("viewer", get("/api/v1/scans/" + ok.get("id").asText() + "/findings")));
        assertThat(findings.get("totalItems").asInt()).isEqualTo(1);

        // CI may only upload: it cannot read findings or start scans
        as("ci", get("/api/v1/scans/" + ok.get("id").asText() + "/findings")).andExpect(status().isForbidden());
        as("ci", postJson("/api/v1/repositories/" + repo + "/scans", Map.of())).andExpect(status().isForbidden());
    }

    private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder putJson(String url, Object b)
            throws Exception {
        return put(url).contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(b));
    }
}
