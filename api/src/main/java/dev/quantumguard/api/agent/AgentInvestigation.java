package dev.quantumguard.api.agent;

import dev.quantumguard.api.repository.CodeRepository;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.time.Instant;

@Entity
@Table(name = "agent_investigation")
public class AgentInvestigation {
    @Id
    private String id;
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "repository_id")
    private CodeRepository repository;
    @Column(nullable = false)
    private String requestedBy;
    @Column(nullable = false)
    private Instant createdAt;
    private String decidedBy;
    private String decision;
    private Instant decidedAt;

    protected AgentInvestigation() {
    }

    public AgentInvestigation(String id, CodeRepository repository, String requestedBy, Instant createdAt) {
        this.id = id;
        this.repository = repository;
        this.requestedBy = requestedBy;
        this.createdAt = createdAt;
    }

    public void decide(String by, boolean approved, Instant at) {
        this.decidedBy = by;
        this.decision = approved ? "APPROVED" : "REJECTED";
        this.decidedAt = at;
    }

    public String getId() { return id; }
    public CodeRepository getRepository() { return repository; }
    public String getRequestedBy() { return requestedBy; }
    public Instant getCreatedAt() { return createdAt; }
    public String getDecidedBy() { return decidedBy; }
    public String getDecision() { return decision; }
    public Instant getDecidedAt() { return decidedAt; }
}
