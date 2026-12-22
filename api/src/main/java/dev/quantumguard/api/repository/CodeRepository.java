package dev.quantumguard.api.repository;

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

/** A codebase under management, plus the business context the Phase 4 risk engine needs. */
@Entity
@Table(name = "code_repository")
public class CodeRepository {
    public enum Criticality { LOW, MEDIUM, HIGH, CRITICAL }

    public enum Sensitivity { PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED }

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;
    @Column(nullable = false, unique = true)
    private String name;
    @Column(nullable = false)
    private String localPath;
    private String ownerTeam;
    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Criticality businessCriticality;
    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Sensitivity dataSensitivity;
    @Column(nullable = false)
    private boolean internetFacing;
    @Column(nullable = false)
    private int dataRetentionYears;
    private Integer migrationYears;   // null = policy default
    @Column(nullable = false)
    private Instant createdAt;
    @Version
    private long version;

    protected CodeRepository() {
    }

    public CodeRepository(String name) {
        this.name = name;
        this.createdAt = Instant.now();
    }

    public void update(String localPath, String ownerTeam, Criticality criticality, Sensitivity sensitivity,
                       boolean internetFacing, int retentionYears, Integer migrationYears) {
        this.migrationYears = migrationYears;
        this.localPath = localPath;
        this.ownerTeam = ownerTeam;
        this.businessCriticality = criticality;
        this.dataSensitivity = sensitivity;
        this.internetFacing = internetFacing;
        this.dataRetentionYears = retentionYears;
    }

    public UUID getId() { return id; }
    public String getName() { return name; }
    public String getLocalPath() { return localPath; }
    public String getOwnerTeam() { return ownerTeam; }
    public Criticality getBusinessCriticality() { return businessCriticality; }
    public Sensitivity getDataSensitivity() { return dataSensitivity; }
    public boolean isInternetFacing() { return internetFacing; }
    public int getDataRetentionYears() { return dataRetentionYears; }
    public Integer getMigrationYears() { return migrationYears; }
    public Instant getCreatedAt() { return createdAt; }
    public long getVersion() { return version; }
}
