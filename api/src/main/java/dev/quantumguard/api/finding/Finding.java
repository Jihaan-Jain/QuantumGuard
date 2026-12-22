package dev.quantumguard.api.finding;

import dev.quantumguard.api.scan.Scan;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.util.Map;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** One engine finding within one scan. Engine-defined vocabularies are stored as strings (engine evolves). */
@Entity
@Table(name = "finding")
public class Finding {
    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "scan_id")
    private Scan scan;
    @Column(nullable = false)
    private String findingKey;
    @Column(nullable = false)
    private String ruleId;
    @Column(nullable = false)
    private String path;
    private int line;
    @Column(nullable = false)
    private String language;
    @Column(nullable = false)
    private String usageKind;
    @Column(name = "code_context", nullable = false)
    private String context;
    private String algorithm;
    private String label;
    @Column(nullable = false)
    private String quantumStatus;
    private String operation;
    private String resolution;
    private double confidence;
    private boolean needsReview;
    private Integer keySize;
    private String curve;
    private String api;
    private String symbol;
    private String evidence;
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false)
    private Map<String, Object> details;

    protected Finding() {
    }

    public Finding(Scan scan, String findingKey, String ruleId, String path, int line, String language,
                   String usageKind, String context, String quantumStatus, double confidence,
                   Map<String, Object> details) {
        this.scan = scan;
        this.findingKey = findingKey;
        this.ruleId = ruleId;
        this.path = path;
        this.line = line;
        this.language = language;
        this.usageKind = usageKind;
        this.context = context;
        this.quantumStatus = quantumStatus;
        this.confidence = confidence;
        this.details = details;
    }

    public void setAttributes(String algorithm, String label, String operation, String resolution, boolean needsReview,
                              Integer keySize, String curve, String api, String symbol, String evidence) {
        this.algorithm = algorithm;
        this.label = label;
        this.operation = operation;
        this.resolution = resolution;
        this.needsReview = needsReview;
        this.keySize = keySize;
        this.curve = curve;
        this.api = api;
        this.symbol = symbol;
        this.evidence = evidence;
    }

    public UUID getId() { return id; }
    public Scan getScan() { return scan; }
    public String getFindingKey() { return findingKey; }
    public String getRuleId() { return ruleId; }
    public String getPath() { return path; }
    public int getLine() { return line; }
    public String getLanguage() { return language; }
    public String getUsageKind() { return usageKind; }
    public String getContext() { return context; }
    public String getAlgorithm() { return algorithm; }
    public String getLabel() { return label; }
    public String getQuantumStatus() { return quantumStatus; }
    public String getOperation() { return operation; }
    public String getResolution() { return resolution; }
    public double getConfidence() { return confidence; }
    public boolean isNeedsReview() { return needsReview; }
    public Integer getKeySize() { return keySize; }
    public String getCurve() { return curve; }
    public String getApi() { return api; }
    public String getSymbol() { return symbol; }
    public String getEvidence() { return evidence; }
    public Map<String, Object> getDetails() { return details; }
}
