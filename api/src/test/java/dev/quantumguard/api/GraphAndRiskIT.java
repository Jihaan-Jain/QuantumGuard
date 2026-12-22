package dev.quantumguard.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** Phase 4 end to end: real engine inventories -> repo graph -> risk in the effective (inherited) context. */
class GraphAndRiskIT extends IntegrationTestBase {

    private UUID repo(String name, String sample, String criticality, String sensitivity, boolean exposed,
                      int retention) throws Exception {
        var req = new HashMap<>(repoRequest(name, SAMPLES.resolve(sample).toString()));
        req.putAll(Map.of("businessCriticality", criticality, "dataSensitivity", sensitivity,
                "internetFacing", exposed, "dataRetentionYears", retention));
        return UUID.fromString(body(as("admin", postJson("/api/v1/repositories", req))
                .andExpect(status().isCreated())).get("id").asText());
    }

    private void scan(UUID repo) throws Exception {
        String id = body(as("analyst", postJson("/api/v1/repositories/" + repo + "/scans", Map.of()))
                .andExpect(status().isAccepted())).get("id").asText();
        assertThat(awaitScan(id).get("status").asText()).isEqualTo("COMPLETED");
    }

    private static List<String> codes(JsonNode finding) {
        List<String> out = new ArrayList<>();
        finding.get("factors").forEach(f -> out.add(f.get("code").asText()));
        return out;
    }

    @Test
    void sharedLibraryInheritsItsConsumersContextAndBlastRadius() throws Exception {
        String payName = uniqueName("payments");
        UUID lib = repo(uniqueName("crypto-commons"), "crypto-commons-java", "MEDIUM", "INTERNAL", false, 1);
        UUID pay = repo(payName, "payments-gateway-java", "CRITICAL", "RESTRICTED", true, 10);
        scan(lib);
        scan(pay);

        JsonNode graph = body(as("viewer", get("/api/v1/graph")).andExpect(status().isOk()));
        assertThat(graph.get("edges")).anySatisfy(e -> {
            assertThat(e.get("consumer").asText()).isEqualTo(pay.toString());
            assertThat(e.get("provider").asText()).isEqualTo(lib.toString());
            assertThat(e.get("via").get(0).asText()).isEqualTo("pkg:maven/com.acme/crypto-commons");
        });

        JsonNode deps = body(as("viewer", get("/api/v1/repositories/" + lib + "/dependents")));
        assertThat(deps.get("direct")).anySatisfy(d -> assertThat(d.get("id").asText()).isEqualTo(pay.toString()));

        JsonNode risk = body(as("viewer", get("/api/v1/repositories/" + lib + "/risk")).andExpect(status().isOk()));
        JsonNode ctx = risk.get("context");
        // the library's own context is MEDIUM/INTERNAL/not exposed/1y; its consumer's is far more demanding
        assertThat(ctx.get("sensitivity").asText()).isEqualTo("RESTRICTED");
        assertThat(ctx.get("internetFacing").asBoolean()).isTrue();
        assertThat(ctx.get("retentionYears").asInt()).isEqualTo(10);
        assertThat(ctx.get("inheritedFrom").size()).isEqualTo(4);
        assertThat(ctx.get("moscaExceeded").asBoolean()).isTrue();

        JsonNode top = risk.get("findings").get(0);
        assertThat(top.get("label").asText()).startsWith("RSA");
        assertThat(top.get("band").asText()).isEqualTo("CRITICAL");
        assertThat(codes(top)).contains("ALGORITHM", "HNDL_MOSCA_EXCEEDED", "DATA_SENSITIVITY", "BLAST_RADIUS");
        assertThat(top.get("factors").toString()).contains("(inherited from ");
        // AES-256-GCM is quantum-resistant: it is never listed as a risk
        risk.get("findings").forEach(f -> assertThat(f.get("label").asText()).doesNotStartWith("AES"));

        // the consumer has no dependents of its own, so no blast-radius points
        JsonNode payRisk = body(as("viewer", get("/api/v1/repositories/" + pay + "/risk?limit=500")));
        assertThat(payRisk.get("dependents")).isEmpty();
        payRisk.get("findings").forEach(f -> assertThat(codes(f)).doesNotContain("BLAST_RADIUS"));
        assertThat(payRisk.get("scoredFindings").asInt()).isEqualTo(payRisk.get("findings").size());

        JsonNode portfolio = body(as("viewer", get("/api/v1/risk")).andExpect(status().isOk()));
        assertThat(portfolio).anySatisfy(r -> assertThat(r.get("name").asText()).isEqualTo(payName));

        as("ci", get("/api/v1/risk")).andExpect(status().isForbidden());
        as("ci", get("/api/v1/graph")).andExpect(status().isForbidden());
    }

    private UUID uploaded(String name, List<String> components, List<String> dependencies) throws Exception {
        UUID repo = createRepo(name, "kyc-service-python");
        Map<String, Object> finding = Map.of("id", "QG-0123456789ab", "rule_id", "java.jca.Cipher", "path", "A.java",
                "line", 3, "language", "java", "usage_kind", "ACTIVE_USAGE", "context", "MAIN",
                "quantum_status", "QUANTUM_VULNERABLE", "confidence", 1.0, "algorithm", "RSA");
        as("ci", postJson("/api/v1/repositories/" + repo + "/scans/upload", Map.of("report", Map.of(
                "findings", List.of(finding),
                "project", Map.of("components", components, "dependencies", dependencies)))))
                .andExpect(status().isCreated());
        return repo;
    }

    @Test
    void transitiveDependentsAreFoundAndCyclesTerminate() throws Exception {
        String t = UUID.randomUUID().toString().substring(0, 8);
        String a = "pkg:maven/t" + t + "/a", b = "pkg:maven/t" + t + "/b", c = "pkg:maven/t" + t + "/c";
        UUID ra = uploaded(uniqueName("a"), List.of(a), List.of(c));        // a -> c: creates the cycle a->c->b->a
        UUID rb = uploaded(uniqueName("b"), List.of(b), List.of(a));        // b -> a
        UUID rc = uploaded(uniqueName("c"), List.of(c), List.of(b));        // c -> b
        JsonNode deps = body(as("viewer", get("/api/v1/repositories/" + ra + "/dependents")));
        assertThat(deps.get("direct")).hasSize(1);
        assertThat(deps.get("direct").get(0).get("id").asText()).isEqualTo(rb.toString());
        List<String> transitive = new ArrayList<>();
        deps.get("transitive").forEach(d -> transitive.add(d.get("id").asText()));
        assertThat(transitive).containsExactlyInAnyOrder(rb.toString(), rc.toString());   // never itself
    }

    @Test
    void invalidPackageUrlsRejectTheWholeUpload() throws Exception {
        UUID repo = createRepo(uniqueName("bad-purl"), "kyc-service-python");
        Map<String, Object> finding = Map.of("id", "QG-0123456789ab", "rule_id", "x", "path", "A.java", "line", 1,
                "language", "java", "usage_kind", "ACTIVE_USAGE", "context", "MAIN",
                "quantum_status", "UNKNOWN", "confidence", 0.5);
        JsonNode err = body(as("ci", postJson("/api/v1/repositories/" + repo + "/scans/upload", Map.of("report",
                Map.of("findings", List.of(finding), "project",
                        Map.of("dependencies", List.of("pkg:npm/../../etc/passwd'; drop table scan;--"))))))
                .andExpect(status().isBadRequest()));
        assertThat(err.get("detail").asText()).contains("invalid package URL");
        assertThat(body(as("viewer", get("/api/v1/repositories/" + repo + "/scans")))).isEmpty();
    }
}
