package dev.quantumguard.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** The API side of the agent: RBAC, four-eyes, audit. The agent itself is a fake HTTP server here. */
class InvestigationIT extends IntegrationTestBase {
    static final String TOKEN = "agent-token-for-tests-0123456789";
    static final String INV = "INV-20261201120000-abc123";
    static final List<String> CALLS = new CopyOnWriteArrayList<>();
    static volatile int decisionStatus = 200;
    static final HttpServer FAKE = fakeAgent();

    static HttpServer fakeAgent() {
        try {
            HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            s.createContext("/", ex -> {
                String auth = ex.getRequestHeaders().getFirst("Authorization");
                String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                CALLS.add(ex.getRequestMethod() + " " + ex.getRequestURI().getPath() + " " + body);
                String path = ex.getRequestURI().getPath();
                int code = 200;
                String out;
                if (!("Bearer " + TOKEN).equals(auth)) {
                    code = 401;
                    out = "{\"detail\":\"unauthorized\"}";
                } else if (path.equals("/investigations")) {
                    code = 202;
                    out = "{\"id\":\"" + INV + "\",\"status\":\"RUNNING\"}";
                } else if (path.endsWith("/decision")) {
                    code = decisionStatus;
                    out = code == 200 ? "{\"id\":\"" + INV + "\",\"status\":\"APPROVED\"}" : "{\"detail\":\"agent says no\"}";
                } else if (path.endsWith("/report")) {
                    out = "# Migration investigation " + INV;
                } else if (path.endsWith("/patch")) {
                    out = "From 0000 Mon Sep 17 00:00:00 2001\nSubject: qg patch\n";
                } else if (path.endsWith("/audit")) {
                    out = "{\"intact\":true,\"events\":[]}";
                } else {
                    out = "{\"id\":\"" + INV + "\",\"status\":\"AWAITING_APPROVAL\"}";
                }
                byte[] b = out.getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(code, b.length);
                ex.getResponseBody().write(b);
                ex.close();
            });
            s.start();
            return s;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @DynamicPropertySource
    static void agentProps(DynamicPropertyRegistry r) {
        r.add("quantumguard.agent.url", () -> "http://127.0.0.1:" + FAKE.getAddress().getPort());
        r.add("quantumguard.agent.token", () -> TOKEN);
    }

    @AfterAll
    static void stop() {
        FAKE.stop(0);
    }

    @Autowired
    JdbcTemplate jdbc;

    @BeforeEach
    void reset() {
        CALLS.clear();
        decisionStatus = 200;
        jdbc.update("delete from agent_investigation");
        jdbc.update("delete from audit_event where target_id = ?", INV);   // every test reuses the fake agent's id
    }

    UUID repo() throws Exception {
        return createRepo("inv-" + UUID.randomUUID().toString().substring(0, 8), "ledger-service-java");
    }

    @Test
    void analystStartsViewerReadsAdminDecidesAndEveryStepIsAudited() throws Exception {
        UUID repo = repo();
        as("viewer", postJson("/api/v1/repositories/" + repo + "/investigations", Map.of())).andExpect(status().isForbidden());
        var started = as("analyst", postJson("/api/v1/repositories/" + repo + "/investigations", Map.of()))
                .andExpect(status().isAccepted());
        assertThat(body(started).get("id").asText()).isEqualTo(INV);
        assertThat(CALLS.get(0)).startsWith("POST /investigations ").contains("\"requested_by\":\"analyst\"")
                .contains(SAMPLES.resolve("ledger-service-java").toRealPath().toString());

        as("viewer", get("/api/v1/investigations/" + INV)).andExpect(status().isOk());
        assertThat(as("viewer", get("/api/v1/investigations/" + INV + "/report")).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString()).startsWith("# Migration investigation");
        as("viewer", get("/api/v1/repositories/" + repo + "/investigations")).andExpect(status().isOk());

        // reading the audit trail and the patch, and deciding, are ADMIN-only
        as("viewer", get("/api/v1/investigations/" + INV + "/audit")).andExpect(status().isForbidden());
        as("analyst", get("/api/v1/investigations/" + INV + "/patch")).andExpect(status().isForbidden());
        as("analyst", postJson("/api/v1/investigations/" + INV + "/decision", Map.of("approve", true)))
                .andExpect(status().isForbidden());

        as("admin", postJson("/api/v1/investigations/" + INV + "/decision", Map.of("approve", true, "comment", "ok")))
                .andExpect(status().isOk());
        assertThat(CALLS.get(CALLS.size() - 1)).contains("\"actor\":\"admin\"").contains("\"approve\":true");
        as("admin", postJson("/api/v1/investigations/" + INV + "/decision", Map.of("approve", false)))
                .andExpect(status().isConflict());                                  // decided once only
        as("admin", get("/api/v1/investigations/" + INV + "/patch")).andExpect(status().isOk());

        List<String> actions = jdbc.queryForList(
                "select action from audit_event where target_id = ? order by id", String.class, INV);
        assertThat(actions).containsExactly("investigation.requested", "investigation.approved",
                "investigation.patch_downloaded");
    }

    @Test
    void theRequesterCannotDecideEvenAsAdmin() throws Exception {
        UUID repo = repo();
        as("admin", postJson("/api/v1/repositories/" + repo + "/investigations", Map.of())).andExpect(status().isAccepted());
        CALLS.clear();
        as("admin", postJson("/api/v1/investigations/" + INV + "/decision", Map.of("approve", true)))
                .andExpect(status().isConflict());
        assertThat(CALLS).isEmpty();                                               // never reached the agent
        assertThat(jdbc.queryForObject("select count(*) from audit_event where target_id = ? and action = ?",
                Integer.class, INV, "investigation.decision_refused")).isEqualTo(1);
    }

    @Test
    void databaseRejectsASelfApprovalEvenIfTheCodeWereBypassed() throws Exception {
        UUID repo = repo();
        as("analyst", postJson("/api/v1/repositories/" + repo + "/investigations", Map.of())).andExpect(status().isAccepted());
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> jdbc.update(
                "update agent_investigation set decided_by = requested_by, decision = 'APPROVED' where id = ?", INV))
                .hasMessageContaining("check");
    }

    @Test
    void agentRefusalIsPassedThroughAndNothingIsRecordedAsDecided() throws Exception {
        UUID repo = repo();
        as("analyst", postJson("/api/v1/repositories/" + repo + "/investigations", Map.of())).andExpect(status().isAccepted());
        decisionStatus = 409;
        var r = as("admin", postJson("/api/v1/investigations/" + INV + "/decision", Map.of("approve", true)))
                .andExpect(status().isConflict());
        assertThat(body(r).get("detail").asText()).isEqualTo("agent says no");
        assertThat(jdbc.queryForObject("select decision from agent_investigation where id = ?", String.class, INV)).isNull();
    }

    @Test
    void unknownOrMalformedIdsAreNotForwarded() throws Exception {
        as("viewer", get("/api/v1/investigations/INV-20991231000000-ffffff")).andExpect(status().isNotFound());
        as("viewer", get("/api/v1/investigations/..%2F..%2Fetc")).andExpect(status().is4xxClientError());
        assertThat(CALLS).isEmpty();
    }
}
