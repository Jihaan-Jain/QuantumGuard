package dev.quantumguard.api.risk;

import dev.quantumguard.api.common.ApiException;
import dev.quantumguard.api.finding.Finding;
import dev.quantumguard.api.finding.FindingRepository;
import dev.quantumguard.api.finding.FindingTriage;
import dev.quantumguard.api.finding.FindingTriageRepository;
import dev.quantumguard.api.graph.DependencyGraphService;
import dev.quantumguard.api.repository.CodeRepository;
import dev.quantumguard.api.repository.CodeRepositoryRepository;
import dev.quantumguard.api.risk.RiskModel.Assessment;
import dev.quantumguard.api.risk.RiskModel.Band;
import dev.quantumguard.api.risk.RiskModel.Factor;
import dev.quantumguard.api.risk.RiskModel.Role;
import dev.quantumguard.api.scan.Scan;
import dev.quantumguard.api.scan.ScanRepository;
import java.time.Clock;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Applies {@link RiskModel} to each repository's latest completed scan, in its effective context. */
@Service
public class RiskService {
    private static final List<String> NOT_USAGE = List.of("COMMENT", "IMPORT", "DEPENDENCY_DECLARED");

    public record RepoRef(UUID id, String name) {
    }

    public record EffectiveContext(CodeRepository.Criticality criticality, CodeRepository.Sensitivity sensitivity,
                                   boolean internetFacing, int retentionYears, int migrationYears,
                                   int yearsToDeadline, int deadlineYear, boolean moscaExceeded,
                                   Map<String, String> inheritedFrom) {
    }

    public record FindingRisk(UUID id, String findingKey, String path, int line, String label, String quantumStatus,
                              String usageKind, String context, int score, Band band, Role role,
                              List<Factor> factors) {
    }

    public record RepositoryRisk(UUID repositoryId, String name, UUID scanId, EffectiveContext context,
                                 List<RepoRef> dependents, int maxScore, Band band, Map<Band, Long> bands,
                                 int scoredFindings, List<FindingRisk> findings) {
    }

    public record RepoSummary(UUID repositoryId, String name, UUID scanId, int maxScore, Band band,
                              Map<Band, Long> bands, int dependents, FindingRisk top) {
    }

    private final CodeRepositoryRepository repos;
    private final ScanRepository scans;
    private final FindingRepository findings;
    private final FindingTriageRepository triage;
    private final DependencyGraphService graphs;
    private final RiskProperties policy;
    private final Clock clock;

    public RiskService(CodeRepositoryRepository repos, ScanRepository scans, FindingRepository findings,
                       FindingTriageRepository triage, DependencyGraphService graphs, RiskProperties policy,
                       Clock clock) {
        this.repos = repos;
        this.scans = scans;
        this.findings = findings;
        this.triage = triage;
        this.graphs = graphs;
        this.policy = policy;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public RepositoryRisk repository(UUID id, int limit) {
        CodeRepository repo = repos.findById(id).orElseThrow(() -> ApiException.notFound("repository", id));
        var graph = graphs.build();
        Map<UUID, CodeRepository> all = repos.findAll().stream()
                .collect(Collectors.toMap(CodeRepository::getId, Function.identity()));
        return assess(repo, graph, all, Math.max(0, Math.min(limit, 500)));
    }

    @Transactional(readOnly = true)
    public List<RepoSummary> portfolio() {
        var graph = graphs.build();
        Map<UUID, CodeRepository> all = repos.findAll().stream()
                .collect(Collectors.toMap(CodeRepository::getId, Function.identity()));
        return all.values().stream()
                .map(r -> assess(r, graph, all, 1))
                .map(r -> new RepoSummary(r.repositoryId(), r.name(), r.scanId(), r.maxScore(), r.band(), r.bands(),
                        r.dependents().size(), r.findings().isEmpty() ? null : r.findings().get(0)))
                .sorted(Comparator.comparingInt(RepoSummary::maxScore).reversed().thenComparing(RepoSummary::name))
                .toList();
    }

    private RepositoryRisk assess(CodeRepository repo, DependencyGraphService.Graph graph,
                                  Map<UUID, CodeRepository> all, int limit) {
        Set<UUID> consumers = graph.transitiveConsumers(repo.getId());
        List<RepoRef> dependents = consumers.stream().map(all::get).filter(java.util.Objects::nonNull)
                .map(r -> new RepoRef(r.getId(), r.getName())).sorted(Comparator.comparing(RepoRef::name)).toList();
        EffectiveContext ctx = effectiveContext(repo, consumers.stream().map(all::get)
                .filter(java.util.Objects::nonNull).toList());
        var modelCtx = new RiskModel.Context(ctx.criticality(), ctx.sensitivity(), ctx.internetFacing(),
                new RiskModel.Mosca(ctx.retentionYears(), ctx.migrationYears(), ctx.yearsToDeadline(),
                        ctx.deadlineYear()), dependents.size(), ctx.inheritedFrom());

        Scan scan = scans.findFirstByRepositoryIdAndStatusOrderByCreatedAtDesc(repo.getId(), Scan.Status.COMPLETED)
                .orElse(null);
        Map<Band, Long> bands = new EnumMap<>(Band.class);
        if (scan == null) {
            return new RepositoryRisk(repo.getId(), repo.getName(), null, ctx, dependents, 0, Band.NONE, bands, 0,
                    List.of());
        }
        List<Finding> rows = findings.findByScanIdAndUsageKindNotIn(scan.getId(), NOT_USAGE);
        Map<String, FindingTriage.State> states = triage.findByRepositoryIdAndFindingKeyIn(repo.getId(),
                        rows.stream().map(Finding::getFindingKey).toList()).stream()
                .collect(Collectors.toMap(FindingTriage::getFindingKey, FindingTriage::getState));
        List<FindingRisk> risks = new ArrayList<>();
        for (Finding f : rows) {
            FindingTriage.State st = states.get(f.getFindingKey());
            Assessment a = RiskModel.assess(new RiskModel.FindingFacts(f.getUsageKind(), f.getContext(),
                    f.getQuantumStatus(), str(f.getDetails().get("primitive")), f.getOperation(), f.getAlgorithm(),
                    f.getResolution(), st == null ? null : st.name(), notAfter(f.getDetails())), modelCtx);
            if (a.score() > 0) {
                bands.merge(a.band(), 1L, Long::sum);
                risks.add(new FindingRisk(f.getId(), f.getFindingKey(), f.getPath(), f.getLine(),
                        f.getLabel() != null ? f.getLabel() : f.getAlgorithm(), f.getQuantumStatus(),
                        f.getUsageKind(), f.getContext(), a.score(), a.band(), a.role(), a.factors()));
            }
        }
        risks.sort(Comparator.comparingInt(FindingRisk::score).reversed()
                .thenComparing(FindingRisk::path).thenComparingInt(FindingRisk::line));
        int max = risks.isEmpty() ? 0 : risks.get(0).score();
        return new RepositoryRisk(repo.getId(), repo.getName(), scan.getId(), ctx, dependents, max,
                RiskModel.band(max), bands, risks.size(), risks.subList(0, Math.min(limit, risks.size())));
    }

    /** The most demanding context among the repo and everything that depends on it (data flows through it). */
    EffectiveContext effectiveContext(CodeRepository repo, List<CodeRepository> consumers) {
        Map<String, String> from = new LinkedHashMap<>();
        var crit = repo.getBusinessCriticality();
        var sens = repo.getDataSensitivity();
        boolean exposed = repo.isInternetFacing();
        int retention = repo.getDataRetentionYears();
        for (CodeRepository c : consumers) {
            if (c.getBusinessCriticality().compareTo(crit) > 0) {
                crit = c.getBusinessCriticality();
                from.put("criticality", c.getName());
            }
            if (c.getDataSensitivity().compareTo(sens) > 0) {
                sens = c.getDataSensitivity();
                from.put("sensitivity", c.getName());
            }
            if (c.isInternetFacing() && !exposed) {
                exposed = true;
                from.put("exposure", c.getName());
            }
            if (c.getDataRetentionYears() > retention) {
                retention = c.getDataRetentionYears();
                from.put("retention", c.getName());
            }
        }
        int migration = repo.getMigrationYears() != null ? repo.getMigrationYears() : policy.defaultMigrationYears();
        int left = Math.max(0, policy.deadlineYear() - LocalDate.now(clock).getYear());
        return new EffectiveContext(crit, sens, exposed, retention, migration, left, policy.deadlineYear(),
                retention + migration > left, Map.copyOf(from));
    }

    private static String str(Object o) {
        return o instanceof String s ? s : null;
    }

    private static LocalDate notAfter(Map<String, Object> details) {
        if (details.get("attributes") instanceof Map<?, ?> attrs && attrs.get("not_valid_after") instanceof String s
                && s.length() >= 10) {
            try {
                return LocalDate.parse(s.substring(0, 10));
            } catch (DateTimeParseException e) {
                return null;     // untrusted report data: unparseable dates are ignored, not fatal
            }
        }
        return null;
    }
}
