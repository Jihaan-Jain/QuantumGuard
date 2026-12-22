package dev.quantumguard.api.finding;

import dev.quantumguard.api.audit.AuditService;
import dev.quantumguard.api.common.ApiException;
import dev.quantumguard.api.common.PageResponse;
import dev.quantumguard.api.scan.Scan;
import dev.quantumguard.api.scan.ScanRepository;
import jakarta.persistence.criteria.Predicate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class FindingService {
    private final FindingRepository findings;
    private final FindingTriageRepository triage;
    private final ScanRepository scans;
    private final AuditService audit;

    public FindingService(FindingRepository findings, FindingTriageRepository triage, ScanRepository scans,
                          AuditService audit) {
        this.findings = findings;
        this.triage = triage;
        this.scans = scans;
        this.audit = audit;
    }

    public record Filter(String quantumStatus, String usageKind, String context, Boolean needsReview, String algorithm,
                         String pathContains, FindingTriage.State triageState) {
    }

    public record TriageView(FindingTriage.State state, String comment, String updatedBy, Instant updatedAt,
                             long version) {
        static TriageView of(FindingTriage t) {
            return t == null ? null : new TriageView(t.getState(), t.getComment(), t.getUpdatedBy(), t.getUpdatedAt(),
                    t.getVersion());
        }
    }

    public record FindingView(UUID id, UUID scanId, String findingKey, String ruleId, String path, int line,
                              String language, String usageKind, String context, String algorithm, String label,
                              String quantumStatus, String operation, String resolution, double confidence,
                              boolean needsReview, Integer keySize, String curve, String api, String symbol,
                              String evidence, Object notes, Object mlSuggestion, TriageView triage) {
        static FindingView of(Finding f, UUID scanId, FindingTriage t) {
            return new FindingView(f.getId(), scanId, f.getFindingKey(), f.getRuleId(), f.getPath(), f.getLine(),
                    f.getLanguage(), f.getUsageKind(), f.getContext(), f.getAlgorithm(), f.getLabel(),
                    f.getQuantumStatus(), f.getOperation(), f.getResolution(), f.getConfidence(), f.isNeedsReview(),
                    f.getKeySize(), f.getCurve(), f.getApi(), f.getSymbol(), f.getEvidence(),
                    f.getDetails().get("notes"), f.getDetails().get("ml_suggestion"), TriageView.of(t));
        }
    }

    @Transactional(readOnly = true)
    public PageResponse<FindingView> list(UUID scanId, Filter filter, int page, int size) {
        Scan scan = scans.findById(scanId).orElseThrow(() -> ApiException.notFound("scan", scanId));
        UUID repoId = scan.getRepository().getId();
        Specification<Finding> spec = (root, q, cb) -> {
            List<Predicate> p = new ArrayList<>();
            p.add(cb.equal(root.get("scan").get("id"), scanId));
            if (filter.quantumStatus() != null) p.add(cb.equal(root.get("quantumStatus"), filter.quantumStatus()));
            if (filter.usageKind() != null) p.add(cb.equal(root.get("usageKind"), filter.usageKind()));
            if (filter.context() != null) p.add(cb.equal(root.get("context"), filter.context()));
            if (filter.needsReview() != null) p.add(cb.equal(root.get("needsReview"), filter.needsReview()));
            if (filter.algorithm() != null) p.add(cb.equal(root.get("algorithm"), filter.algorithm()));
            if (filter.pathContains() != null) {
                p.add(cb.like(root.get("path"), "%" + escapeLike(filter.pathContains()) + "%", '\\'));
            }
            if (filter.triageState() != null) {
                var sub = q.subquery(String.class);
                var t = sub.from(FindingTriage.class);
                sub.select(t.get("findingKey")).where(cb.equal(t.get("repositoryId"), repoId),
                        cb.equal(t.get("state"), filter.triageState()));
                p.add(root.get("findingKey").in(sub));
            }
            return cb.and(p.toArray(Predicate[]::new));
        };
        var pageable = PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 500),
                Sort.by("path", "line", "findingKey"));
        var result = findings.findAll(spec, pageable);
        var keys = result.getContent().stream().map(Finding::getFindingKey).toList();
        Map<String, FindingTriage> tri = keys.isEmpty() ? Map.of() : triage.findByRepositoryIdAndFindingKeyIn(repoId, keys)
                .stream().collect(Collectors.toMap(FindingTriage::getFindingKey, Function.identity()));
        return PageResponse.of(result, f -> FindingView.of(f, scanId, tri.get(f.getFindingKey())));
    }

    @Transactional(readOnly = true)
    public FindingView get(UUID id) {
        Finding f = findings.findById(id).orElseThrow(() -> ApiException.notFound("finding", id));
        UUID repoId = f.getScan().getRepository().getId();
        return FindingView.of(f, f.getScan().getId(),
                triage.findByRepositoryIdAndFindingKey(repoId, f.getFindingKey()).orElse(null));
    }

    @Transactional
    public FindingView setTriage(UUID findingId, FindingTriage.State state, String comment, Long expectedVersion,
                                 String actor) {
        Finding f = findings.findById(findingId).orElseThrow(() -> ApiException.notFound("finding", findingId));
        boolean needsJustification = state == FindingTriage.State.FALSE_POSITIVE
                || state == FindingTriage.State.ACCEPTED_RISK;
        if (needsJustification && (comment == null || comment.isBlank())) {
            throw ApiException.badRequest(state + " requires a comment explaining the decision");
        }
        UUID repoId = f.getScan().getRepository().getId();
        var existing = triage.findByRepositoryIdAndFindingKey(repoId, f.getFindingKey());
        if (expectedVersion != null && existing.map(FindingTriage::getVersion).orElse(-1L) != expectedVersion.longValue()) {
            throw ApiException.conflict("triage was changed by someone else; reload and retry");
        }
        var t = existing.orElseGet(() -> new FindingTriage(repoId, f.getFindingKey()));
        Map<String, Object> details = new HashMap<>();
        details.put("findingKey", f.getFindingKey());
        details.put("from", t.getState() == null ? null : t.getState().name());
        details.put("to", state.name());
        details.put("comment", comment);
        t.set(state, comment, actor);
        triage.saveAndFlush(t);
        audit.record(actor, "FINDING_TRIAGED", "finding", findingId, details);
        return FindingView.of(f, f.getScan().getId(), t);
    }

    private static String escapeLike(String s) {
        return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }
}
