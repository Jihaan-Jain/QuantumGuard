package dev.quantumguard.api.agent;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.quantumguard.api.common.ApiException;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

/** HTTP client for the internal agent service. Responses are size-capped; agent errors map to API errors. */
@Component
public class AgentClient {
    static final int MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
    private final AgentProperties props;
    private final ObjectMapper json;
    private final HttpClient http;

    public AgentClient(AgentProperties props, ObjectMapper json) {
        this.props = props;
        this.json = json;
        this.http = HttpClient.newBuilder().connectTimeout(props.timeout()).followRedirects(HttpClient.Redirect.NEVER).build();
    }

    public JsonNode start(String source, String requestedBy) {
        return parse(send("POST", "/investigations", Map.of("source", source, "requested_by", requestedBy)));
    }

    public JsonNode get(String id) {
        return parse(send("GET", "/investigations/" + id, null));
    }

    public JsonNode audit(String id) {
        return parse(send("GET", "/investigations/" + id + "/audit", null));
    }

    public String report(String id) {
        return send("GET", "/investigations/" + id + "/report", null);
    }

    public String patch(String id) {
        return send("GET", "/investigations/" + id + "/patch", null);
    }

    public JsonNode decide(String id, boolean approve, String actor, String comment) {
        return parse(send("POST", "/investigations/" + id + "/decision",
                Map.of("approve", approve, "actor", actor, "comment", comment == null ? "" : comment)));
    }

    private String send(String method, String path, Object body) {
        if (!props.configured()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "the engineering agent is not configured");
        }
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(props.url().replaceAll("/+$", "") + path))
                    .timeout(props.timeout())
                    .header("Authorization", "Bearer " + props.token());
            if (body != null) {
                b.header("Content-Type", "application/json")
                        .method(method, HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(body)));
            } else {
                b.method(method, HttpRequest.BodyPublishers.noBody());
            }
            HttpResponse<InputStream> r = http.send(b.build(), HttpResponse.BodyHandlers.ofInputStream());
            String text;
            try (InputStream in = r.body()) {
                byte[] bytes = in.readNBytes(MAX_RESPONSE_BYTES + 1);
                if (bytes.length > MAX_RESPONSE_BYTES) {
                    throw new ApiException(HttpStatus.BAD_GATEWAY, "agent response too large");
                }
                text = new String(bytes, StandardCharsets.UTF_8);
            }
            int s = r.statusCode();
            if (s >= 200 && s < 300) {
                return text;
            }
            String detail = detail(text);
            throw switch (s) {
                case 400, 422 -> ApiException.badRequest("agent refused the request: " + detail);
                case 404 -> ApiException.notFound("investigation", path);
                case 409 -> ApiException.conflict(detail);
                default -> new ApiException(HttpStatus.BAD_GATEWAY, "agent error (HTTP " + s + ")");
            };
        } catch (IOException e) {
            throw new ApiException(HttpStatus.BAD_GATEWAY, "agent unavailable");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ApiException(HttpStatus.BAD_GATEWAY, "agent call interrupted");
        }
    }

    private String detail(String text) {
        try {
            JsonNode n = json.readTree(text).get("detail");
            return n == null ? "" : (n.isTextual() ? n.asText() : n.toString());
        } catch (IOException e) {
            return "";
        }
    }

    private JsonNode parse(String text) {
        try {
            return json.readTree(text);
        } catch (IOException e) {
            throw new ApiException(HttpStatus.BAD_GATEWAY, "agent returned invalid JSON");
        }
    }
}
