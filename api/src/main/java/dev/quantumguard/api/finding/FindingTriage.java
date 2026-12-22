package dev.quantumguard.api.finding;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.UUID;

/**
 * Triage is keyed by (repository, finding fingerprint), not by scan row, so a decision made once carries over
 * to every later scan that reports the same finding.
 */
@Entity
@Table(name = "finding_triage")
public class FindingTriage {
    public enum State { CONFIRMED, FALSE_POSITIVE, ACCEPTED_RISK, MIGRATION_PLANNED }

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;
    @Column(nullable = false)
    private UUID repositoryId;
    @Column(nullable = false)
    private String findingKey;
    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private State state;
    private String comment;
    @Column(nullable = false)
    private String updatedBy;
    @Column(nullable = false)
    private Instant updatedAt;
    @Version
    private long version;

    protected FindingTriage() {
    }

    public FindingTriage(UUID repositoryId, String findingKey) {
        this.repositoryId = repositoryId;
        this.findingKey = findingKey;
    }

    public void set(State state, String comment, String user) {
        this.state = state;
        this.comment = comment;
        this.updatedBy = user;
        this.updatedAt = Instant.now();
    }

    public UUID getRepositoryId() { return repositoryId; }
    public String getFindingKey() { return findingKey; }
    public State getState() { return state; }
    public String getComment() { return comment; }
    public String getUpdatedBy() { return updatedBy; }
    public Instant getUpdatedAt() { return updatedAt; }
    public long getVersion() { return version; }
}
