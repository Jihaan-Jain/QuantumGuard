package dev.quantumguard.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import dev.quantumguard.api.repository.CodeRepository;
import dev.quantumguard.api.repository.CodeRepositoryRepository;
import dev.quantumguard.api.scan.Scan;
import dev.quantumguard.api.scan.ScanRepository;
import dev.quantumguard.api.scan.ScanRunner;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

class SecurityAndValidationIT extends IntegrationTestBase {
    @Autowired
    CodeRepositoryRepository repos;
    @Autowired
    ScanRepository scans;
    @Autowired
    ScanRunner runner;

    @Test
    void unauthenticatedRequestsAreRejectedButHealthIsPublic() throws Exception {
        mvc.perform(get("/api/v1/repositories")).andExpect(status().isUnauthorized());
        mvc.perform(get("/actuator/health")).andExpect(status().isOk());
        as("viewer", get("/actuator/metrics")).andExpect(status().isForbidden());
        as("admin", get("/actuator/metrics")).andExpect(status().isOk()); // prometheus export is disabled in tests by Boot
    }

    @Test
    void wrongPasswordIsRejected() throws Exception {
        mvc.perform(get("/api/v1/repositories").with(
                org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors
                        .httpBasic("admin", "nope"))).andExpect(status().isUnauthorized());
    }

    @Test
    void roleHierarchyIsEnforced() throws Exception {
        String path = SAMPLES.resolve("kyc-service-python").toString();
        as("viewer", postJson("/api/v1/repositories", repoRequest(uniqueName("v"), path))).andExpect(status().isForbidden());
        as("analyst", postJson("/api/v1/repositories", repoRequest(uniqueName("a"), path))).andExpect(status().isForbidden());
        as("admin", get("/api/v1/repositories")).andExpect(status().isOk());   // ADMIN implies VIEWER
        as("analyst", get("/api/v1/audit")).andExpect(status().isForbidden());
    }

    @Test
    void repositoryPathsAreConfinedToAllowedRoots() throws Exception {
        String[][] cases = {
                {"relative/path", "must be absolute"},
                {"/etc", "outside the allowed scan roots"},
                {SAMPLES.resolve("../discovery").toString(), "outside the allowed scan roots"},
                {SAMPLES.resolve("does-not-exist").toString(), "does not exist"},
                {SAMPLES.resolve("kyc-service-python/requirements.txt").toString(), "not a directory"},
        };
        for (String[] c : cases) {
            JsonNode err = body(as("admin", postJson("/api/v1/repositories", repoRequest(uniqueName("p"), c[0])))
                    .andExpect(status().isBadRequest()));
            assertThat(err.get("detail").asText()).as(c[0]).contains(c[1]);
        }
    }

    @Test
    void validationErrorsAreReportedPerField() throws Exception {
        JsonNode err = body(as("admin", postJson("/api/v1/repositories",
                Map.of("name", "bad name!", "localPath", "", "dataRetentionYears", 500)))
                .andExpect(status().isBadRequest()));
        assertThat(err.get("errors").toString())
                .contains("name:", "localPath:", "businessCriticality:", "dataSensitivity:", "dataRetentionYears:");
    }

    @Test
    void duplicateRepositoryNamesConflict() throws Exception {
        String name = uniqueName("dup");
        createRepo(name, "kyc-service-python");
        as("admin", postJson("/api/v1/repositories", repoRequest(name, SAMPLES.resolve("kyc-service-python").toString())))
                .andExpect(status().isConflict());
    }

    @Test
    void unknownIdsAre404AsProblemDetails() throws Exception {
        JsonNode err = body(as("viewer", get("/api/v1/scans/" + java.util.UUID.randomUUID()))
                .andExpect(status().isNotFound()));
        assertThat(err.get("status").asInt()).isEqualTo(404);
    }

    @Test
    void requestIdIsEchoedOrGenerated() throws Exception {
        as("viewer", get("/api/v1/repositories").header("X-Request-Id", "abc-123"))
                .andExpect(header().string("X-Request-Id", "abc-123"));
        String generated = as("viewer", get("/api/v1/repositories").header("X-Request-Id", "bad id\nx"))
                .andReturn().getResponse().getHeader("X-Request-Id");
        assertThat(generated).isNotEqualTo("bad id\nx").hasSize(36);
    }

    @Test
    void scansInterruptedByRestartAreFailed() {
        var repo = new CodeRepository(uniqueName("restart"));
        repo.update(SAMPLES.toString(), null, CodeRepository.Criticality.LOW, CodeRepository.Sensitivity.PUBLIC,
                false, 0, null);
        repos.save(repo);
        Scan s = new Scan(repo, Scan.Source.API, "analyst");
        s.markRunning();
        scans.save(s);
        runner.failInterruptedScans();
        Scan after = scans.findById(s.getId()).orElseThrow();
        assertThat(after.getStatus()).isEqualTo(Scan.Status.FAILED);
        assertThat(after.getFailureReason()).contains("restart");
    }
}
