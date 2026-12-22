package dev.quantumguard.api;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.testcontainers.containers.PostgreSQLContainer;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
public abstract class IntegrationTestBase {
    @ServiceConnection
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine");

    static {
        POSTGRES.start(); // shared by all test classes (Spring context is cached too)
    }

    protected static final Path SAMPLES = Path.of(System.getProperty("qg.samples"));

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("quantumguard.scan.engine-command", () -> System.getProperty("qg.engine"));
        r.add("quantumguard.scan.allowed-roots", () -> SAMPLES.toString());
    }

    @Autowired
    protected MockMvc mvc;
    @Autowired
    protected ObjectMapper json;

    protected ResultActions as(String user, MockHttpServletRequestBuilder req) throws Exception {
        return mvc.perform(req.with(httpBasic(user, user + "-pw")));
    }

    protected JsonNode body(ResultActions r) throws Exception {
        return json.readTree(r.andReturn().getResponse().getContentAsString());
    }

    protected MockHttpServletRequestBuilder postJson(String url, Object payload) throws Exception {
        return post(url).contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(payload));
    }

    protected Map<String, Object> repoRequest(String name, String path) {
        return Map.of("name", name, "localPath", path, "ownerTeam", "payments",
                "businessCriticality", "CRITICAL", "dataSensitivity", "RESTRICTED",
                "internetFacing", true, "dataRetentionYears", 10);
    }

    protected UUID createRepo(String name, String sample) throws Exception {
        var r = as("admin", postJson("/api/v1/repositories", repoRequest(name, SAMPLES.resolve(sample).toString())));
        return UUID.fromString(body(r).get("id").asText());
    }

    protected JsonNode awaitScan(String scanId) throws Exception {
        Instant deadline = Instant.now().plus(Duration.ofSeconds(60));
        while (Instant.now().isBefore(deadline)) {
            JsonNode s = body(as("viewer", get("/api/v1/scans/" + scanId)));
            String st = s.get("status").asText();
            if (st.equals("COMPLETED") || st.equals("FAILED")) {
                return s;
            }
            Thread.sleep(100);
        }
        throw new AssertionError("scan did not finish: " + scanId);
    }

    protected String uniqueName(String prefix) {
        return prefix + "-" + UUID.randomUUID().toString().substring(0, 8);
    }
}
