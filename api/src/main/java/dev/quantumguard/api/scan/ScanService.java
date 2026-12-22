package dev.quantumguard.api.scan;

import dev.quantumguard.api.audit.AuditService;
import dev.quantumguard.api.common.ApiException;
import dev.quantumguard.api.finding.Finding;
import dev.quantumguard.api.finding.FindingRepository;
import dev.quantumguard.api.repository.CodeRepositoryRepository;
import dev.quantumguard.api.repository.PathPolicy;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.task.TaskExecutor;
import org.springframework.core.task.TaskRejectedException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ScanService {
    /** Kinds that never describe a cryptographic operation; excluded from diffs. */
    static final List<String> NON_OPERATIONAL = List.of("COMMENT", "IMPORT");

    private final CodeRepositoryRepository repos;
    private final ScanRepository scans;
    private final FindingRepository findings;
    private final PathPolicy pathPolicy;
    private final ScanRunner runner;
    private final ScanIngestionService ingestion;
    private final AuditService audit;
    private final TaskExecutor executor;

    public ScanService(CodeRepositoryRepository repos, ScanRepository scans, FindingRepository findings,
                       PathPolicy pathPolicy, ScanRunner runner, ScanIngestionService ingestion, AuditService audit,
                       @Qualifier("scanExecutor") TaskExecutor executor) {
        this.repos = repos;
        this.scans = scans;
        this.findings = findings;
        this.pathPolicy = pathPolicy;
        this.runner = runner;
        this.ingestion = ingestion;
        this.audit = audit;
        this.executor = executor;
    }

    /** Not transactional on purpose: the scan row must be committed before the worker thread looks for it. */
    public Scan start(UUID repositoryId, String actor) {
        var repo = repos.findById(repositoryId).orElseThrow(() -> ApiException.notFound("repository", repositoryId));
        Path path = pathPolicy.resolve(repo.getLocalPath());  // re-checked: the filesystem may have changed
        Scan scan = scans.save(new Scan(repo, Scan.Source.API, actor));
        audit.record(actor, "SCAN_REQUESTED", "scan", scan.getId(), Map.of("repository", repo.getName()));
        try {
            executor.execute(() -> runner.run(scan.getId(), path));
        } catch (TaskRejectedException e) {
            scan.markFailed("scan queue is full");
            scans.save(scan);
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "scan queue is full; retry later");
        }
        return scan;
    }

    @Transactional
    public Scan upload(UUID repositoryId, Map<String, Object> report, Map<String, Object> cbom, String actor) {
        var repo = repos.findById(repositoryId).orElseThrow(() -> ApiException.notFound("repository", repositoryId));
        Scan scan = scans.save(new Scan(repo, Scan.Source.CI_UPLOAD, actor));
        ingestion.ingest(scan.getId(), report, cbom);
        audit.record(actor, "SCAN_UPLOADED", "scan", scan.getId(), Map.of("repository", repo.getName()));
        return scan;
    }

    public Scan get(UUID id) {
        return scans.findById(id).orElseThrow(() -> ApiException.notFound("scan", id));
    }

    public record DiffEntry(String findingKey, String label, String quantumStatus, String usageKind, String context,
                            String path, int line) {
        static DiffEntry of(Finding f) {
            return new DiffEntry(f.getFindingKey(), f.getLabel(), f.getQuantumStatus(), f.getUsageKind(),
                    f.getContext(), f.getPath(), f.getLine());
        }
    }

    public record Diff(UUID scanId, UUID baseScanId, List<DiffEntry> introduced, List<DiffEntry> resolved) {
    }

    /** What changed since the previous completed scan of the same repository (the basis for PR gating). */
    @Transactional(readOnly = true)
    public Diff diff(UUID scanId) {
        Scan scan = get(scanId);
        if (scan.getStatus() != Scan.Status.COMPLETED) {
            throw ApiException.conflict("scan is not completed: " + scan.getStatus());
        }
        var base = scans.findFirstByRepositoryIdAndStatusAndCreatedAtBeforeOrderByCreatedAtDesc(
                scan.getRepository().getId(), Scan.Status.COMPLETED, scan.getCreatedAt());
        Map<String, Finding> now = byKey(findings.findByScanIdAndUsageKindNotIn(scanId, NON_OPERATIONAL));
        Map<String, Finding> before = base.map(b -> byKey(findings.findByScanIdAndUsageKindNotIn(b.getId(),
                NON_OPERATIONAL))).orElse(Map.of());
        var introduced = now.values().stream().filter(f -> !before.containsKey(f.getFindingKey()))
                .map(DiffEntry::of).sorted(java.util.Comparator.comparing(DiffEntry::path)
                        .thenComparingInt(DiffEntry::line)).toList();
        var resolved = before.values().stream().filter(f -> !now.containsKey(f.getFindingKey()))
                .map(DiffEntry::of).sorted(java.util.Comparator.comparing(DiffEntry::path)
                        .thenComparingInt(DiffEntry::line)).toList();
        return new Diff(scanId, base.map(Scan::getId).orElse(null), introduced, resolved);
    }

    private static Map<String, Finding> byKey(List<Finding> list) {
        return list.stream().collect(Collectors.toMap(Finding::getFindingKey, Function.identity()));
    }
}
