package dev.quantumguard.api.agent;

import com.fasterxml.jackson.databind.JsonNode;
import dev.quantumguard.api.audit.AuditService;
import dev.quantumguard.api.common.ApiException;
import dev.quantumguard.api.repository.CodeRepository;
import dev.quantumguard.api.repository.CodeRepositoryRepository;
import dev.quantumguard.api.repository.PathPolicy;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class InvestigationService {
    private static final Pattern ID = Pattern.compile("INV-\\d{14}-[0-9a-f]{6}");

    private final AgentClient agent;
    private final AgentInvestigationRepository investigations;
    private final CodeRepositoryRepository repositories;
    private final PathPolicy paths;
    private final AuditService audit;
    private final Clock clock;

    public InvestigationService(AgentClient agent, AgentInvestigationRepository investigations,
                                CodeRepositoryRepository repositories, PathPolicy paths, AuditService audit, Clock clock) {
        this.agent = agent;
        this.investigations = investigations;
        this.repositories = repositories;
        this.paths = paths;
        this.audit = audit;
        this.clock = clock;
    }

    @Transactional
    public AgentInvestigation start(UUID repositoryId, String user) {
        CodeRepository repo = repositories.findById(repositoryId)
                .orElseThrow(() -> ApiException.notFound("repository", repositoryId));
        String source = paths.resolve(repo.getLocalPath()).toString();   // re-checked against the allowed roots
        JsonNode started = agent.start(source, user);
        String id = started.path("id").asText();
        if (!ID.matcher(id).matches()) {
            throw new ApiException(org.springframework.http.HttpStatus.BAD_GATEWAY, "agent returned an invalid id");
        }
        AgentInvestigation inv = investigations.save(new AgentInvestigation(id, repo, user, clock.instant()));
        audit.record(user, "investigation.requested", "investigation", id, Map.of("repository", repo.getName()));
        return inv;
    }

    public AgentInvestigation find(String id) {
        if (!ID.matcher(id).matches()) {
            throw ApiException.notFound("investigation", id);
        }
        return investigations.findById(id).orElseThrow(() -> ApiException.notFound("investigation", id));
    }

    @Transactional
    public JsonNode decide(String id, boolean approve, String comment, String user) {
        AgentInvestigation inv = find(id);
        if (inv.getRequestedBy().equals(user)) {
            audit.recordRefusal(user, "investigation.decision_refused", "investigation", id,
                    Map.of("reason", "requester cannot decide on their own investigation"));
            throw ApiException.conflict("four-eyes rule: the requester cannot approve or reject their own investigation");
        }
        if (inv.getDecision() != null) {
            throw ApiException.conflict("already " + inv.getDecision().toLowerCase());
        }
        JsonNode result = agent.decide(id, approve, user, comment);
        inv.decide(user, approve, clock.instant());
        audit.record(user, approve ? "investigation.approved" : "investigation.rejected", "investigation", id,
                Map.of("comment", comment == null ? "" : comment));
        return result;
    }

    @Transactional
    public String patch(String id, String user) {
        find(id);
        String patch = agent.patch(id);
        audit.record(user, "investigation.patch_downloaded", "investigation", id, Map.of("sha256", sha256(patch)));
        return patch;
    }

    private static String sha256(String s) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
