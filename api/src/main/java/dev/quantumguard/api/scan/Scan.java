package dev.quantumguard.api.scan;

import dev.quantumguard.api.repository.CodeRepository;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "scan")
public class Scan {
    public enum Status { QUEUED, RUNNING, COMPLETED, FAILED }

    public enum Source { API, CI_UPLOAD }

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "repository_id")
    private CodeRepository repository;
    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Status status;
    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Source source;
    @Column(nullable = false)
    private String requestedBy;
    @Column(nullable = false)
    private Instant createdAt;
    private Instant startedAt;
    private Instant finishedAt;
    private String engineVersion;
    private Integer filesScanned;
    @JdbcTypeCode(SqlTypes.JSON)
    private Map<String, Object> summary;
    @JdbcTypeCode(SqlTypes.JSON)
    private Map<String, Object> cbom;
    @JdbcTypeCode(SqlTypes.JSON)
    private List<Object> engineErrors;
    private String failureReason;

    protected Scan() {
    }

    public Scan(CodeRepository repository, Source source, String requestedBy) {
        this.repository = repository;
        this.source = source;
        this.requestedBy = requestedBy;
        this.status = Status.QUEUED;
        this.createdAt = Instant.now();
    }

    public void markRunning() {
        status = Status.RUNNING;
        startedAt = Instant.now();
    }

    public void markCompleted(String engineVersion, Integer filesScanned, Map<String, Object> summary,
                              Map<String, Object> cbom, List<Object> errors) {
        if (startedAt == null) {
            startedAt = Instant.now();
        }
        this.status = Status.COMPLETED;
        this.finishedAt = Instant.now();
        this.engineVersion = engineVersion;
        this.filesScanned = filesScanned;
        this.summary = summary;
        this.cbom = cbom;
        this.engineErrors = errors;
    }

    public void markFailed(String reason) {
        status = Status.FAILED;
        finishedAt = Instant.now();
        failureReason = reason == null ? "unknown error" : reason.substring(0, Math.min(reason.length(), 2000));
    }

    public UUID getId() { return id; }
    public CodeRepository getRepository() { return repository; }
    public Status getStatus() { return status; }
    public Source getSource() { return source; }
    public String getRequestedBy() { return requestedBy; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getStartedAt() { return startedAt; }
    public Instant getFinishedAt() { return finishedAt; }
    public String getEngineVersion() { return engineVersion; }
    public Integer getFilesScanned() { return filesScanned; }
    public Map<String, Object> getSummary() { return summary; }
    public Map<String, Object> getCbom() { return cbom; }
    public List<Object> getEngineErrors() { return engineErrors; }
    public String getFailureReason() { return failureReason; }
}
