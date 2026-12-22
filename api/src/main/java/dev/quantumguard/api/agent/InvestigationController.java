package dev.quantumguard.api.agent;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.net.URI;
import java.security.Principal;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Engineering agent investigations. Start: ANALYST. Read: VIEWER. Decide, audit, patch: ADMIN, never the requester. */
@RestController
@RequestMapping("/api/v1")
public class InvestigationController {
    private static final MediaType MARKDOWN = MediaType.parseMediaType("text/markdown;charset=UTF-8");
    private static final MediaType PATCH = MediaType.parseMediaType("text/x-diff;charset=UTF-8");

    private final InvestigationService service;
    private final AgentInvestigationRepository investigations;
    private final AgentClient agent;

    public InvestigationController(InvestigationService service, AgentInvestigationRepository investigations,
                                   AgentClient agent) {
        this.service = service;
        this.investigations = investigations;
        this.agent = agent;
    }

    public record InvestigationSummary(String id, UUID repositoryId, String requestedBy, Instant createdAt,
                                       String decidedBy, String decision, Instant decidedAt) {
        static InvestigationSummary of(AgentInvestigation i) {
            return new InvestigationSummary(i.getId(), i.getRepository().getId(), i.getRequestedBy(), i.getCreatedAt(),
                    i.getDecidedBy(), i.getDecision(), i.getDecidedAt());
        }
    }

    public record DecisionRequest(@NotNull Boolean approve, @Size(max = 1000) String comment) {
    }

    @PostMapping("/repositories/{id}/investigations")
    public ResponseEntity<InvestigationSummary> start(@PathVariable UUID id, Principal user) {
        AgentInvestigation inv = service.start(id, user.getName());
        return ResponseEntity.accepted().location(URI.create("/api/v1/investigations/" + inv.getId()))
                .body(InvestigationSummary.of(inv));
    }

    @GetMapping("/repositories/{id}/investigations")
    public List<InvestigationSummary> list(@PathVariable UUID id) {
        return investigations.findByRepositoryIdOrderByCreatedAtDesc(id).stream().map(InvestigationSummary::of).toList();
    }

    @GetMapping("/investigations/{id}")
    public JsonNode get(@PathVariable String id) {
        return agent.get(service.find(id).getId());
    }

    @GetMapping("/investigations/{id}/report")
    public ResponseEntity<String> report(@PathVariable String id) {
        return ResponseEntity.ok().contentType(MARKDOWN).body(agent.report(service.find(id).getId()));
    }

    @GetMapping("/investigations/{id}/audit")
    public JsonNode audit(@PathVariable String id) {
        return agent.audit(service.find(id).getId());
    }

    @PostMapping("/investigations/{id}/decision")
    public JsonNode decide(@PathVariable String id, @Valid @RequestBody DecisionRequest req, Principal user) {
        return service.decide(id, req.approve(), req.comment(), user.getName());
    }

    @GetMapping("/investigations/{id}/patch")
    public ResponseEntity<String> patch(@PathVariable String id, Principal user) {
        return ResponseEntity.ok().contentType(PATCH)
                .header("Content-Disposition", "attachment; filename=\"" + id + ".patch\"")
                .body(service.patch(id, user.getName()));
    }
}
