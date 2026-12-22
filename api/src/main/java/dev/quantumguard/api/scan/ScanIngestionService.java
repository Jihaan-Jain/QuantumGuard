package dev.quantumguard.api.scan;

import dev.quantumguard.api.common.ApiException;
import dev.quantumguard.api.finding.Finding;
import dev.quantumguard.api.finding.FindingRepository;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

/**
 * Validates an engine report (from our subprocess or uploaded by CI, so treated as untrusted input) and stores it.
 * All-or-nothing: an invalid finding rejects the whole report.
 */
@Service
public class ScanIngestionService {
    static final int MAX_FINDINGS = 100_000;
    private static final Pattern KEY = Pattern.compile("QG-[0-9a-f]{12}");

    private static final Pattern PURL = Pattern.compile("pkg:(maven|pypi)/[A-Za-z0-9._\\-]+(/[A-Za-z0-9._\\-]+)?");
    private static final int MAX_PACKAGES = 5000;

    private final ScanRepository scans;
    private final FindingRepository findings;
    private final JdbcTemplate jdbc;

    public ScanIngestionService(ScanRepository scans, FindingRepository findings, JdbcTemplate jdbc) {
        this.jdbc = jdbc;
        this.scans = scans;
        this.findings = findings;
    }

    @Transactional
    public Scan ingest(UUID scanId, Map<String, Object> report, Map<String, Object> cbom) {
        Scan scan = scans.findById(scanId).orElseThrow(() -> ApiException.notFound("scan", scanId));
        if (!(report.get("findings") instanceof List<?> raw)) {
            throw ApiException.badRequest("report.findings must be a list");
        }
        if (raw.size() > MAX_FINDINGS) {
            throw ApiException.badRequest("report has more than " + MAX_FINDINGS + " findings");
        }
        if (cbom != null && !"CycloneDX".equals(cbom.get("bomFormat"))) {
            throw ApiException.badRequest("cbom.bomFormat must be CycloneDX");
        }
        Set<String> keys = new HashSet<>();
        List<Finding> rows = new ArrayList<>(raw.size());
        for (int i = 0; i < raw.size(); i++) {
            if (!(raw.get(i) instanceof Map<?, ?> m)) {
                throw ApiException.badRequest("report.findings[" + i + "] must be an object");
            }
            @SuppressWarnings("unchecked")
            var f = new Fields((Map<String, Object>) m, "report.findings[" + i + "]");
            String key = f.str("id", 32, true);
            if (!KEY.matcher(key).matches()) {
                throw ApiException.badRequest(f.at + ".id has an invalid format");
            }
            if (!keys.add(key)) {
                throw ApiException.badRequest(f.at + ".id is duplicated: " + key);
            }
            double confidence = f.num("confidence");
            if (confidence < 0 || confidence > 1) {
                throw ApiException.badRequest(f.at + ".confidence must be within [0,1]");
            }
            var row = new Finding(scan, key, f.str("rule_id", 80, true), f.str("path", 1024, true),
                    f.integer("line", true, 1).intValue(), f.str("language", 16, true), f.str("usage_kind", 32, true),
                    f.str("context", 16, true), f.str("quantum_status", 32, true), confidence, f.map);
            Long keySize = f.integer("key_size", false, 1);
            row.setAttributes(f.str("algorithm", 64, false), f.str("label", 128, false),
                    f.str("operation", 32, false), f.str("resolution", 32, false),
                    Boolean.TRUE.equals(f.map.get("needs_review")), keySize == null ? null : keySize.intValue(),
                    f.str("curve", 64, false), f.str("api", 256, false), f.str("symbol", 256, false),
                    f.str("evidence", 512, false));
            rows.add(row);
        }
        Map<String, List<String>> packages = packages(report.get("project"));
        findings.saveAll(rows);
        findings.flush();   // the scan row may be new in this transaction (CI upload): write it before plain JDBC
        List<Object[]> batch = new ArrayList<>();
        packages.forEach((role, purls) -> purls.forEach(p -> batch.add(new Object[] {scan.getId(), role, p})));
        jdbc.batchUpdate("insert into scan_package (scan_id, role, purl) values (?, ?, ?) on conflict do nothing",
                batch);
        @SuppressWarnings("unchecked")
        Map<String, Object> scanner = report.get("scanner") instanceof Map<?, ?> s ? (Map<String, Object>) s : Map.of();
        @SuppressWarnings("unchecked")
        Map<String, Object> summary = report.get("summary") instanceof Map<?, ?> s ? (Map<String, Object>) s : Map.of();
        @SuppressWarnings("unchecked")
        List<Object> errors = report.get("errors") instanceof List<?> e ? (List<Object>) e : List.of();
        Integer files = report.get("files_scanned") instanceof Number n ? n.intValue() : null;
        String version = scanner.get("version") instanceof String v ? v.substring(0, Math.min(v.length(), 32)) : null;
        scan.markCompleted(version, files, summary, cbom, errors);
        return scan;
    }

    /** Optional `project` inventory: validated like everything else in an untrusted report. */
    private static Map<String, List<String>> packages(Object project) {
        if (project == null) {
            return Map.of();
        }
        if (!(project instanceof Map<?, ?> p)) {
            throw ApiException.badRequest("report.project must be an object");
        }
        Map<String, List<String>> out = new java.util.LinkedHashMap<>();
        for (var e : Map.of("components", "COMPONENT", "dependencies", "DEPENDENCY").entrySet()) {
            Object v = p.get(e.getKey());
            if (v == null) {
                continue;
            }
            if (!(v instanceof List<?> list) || list.size() > MAX_PACKAGES) {
                throw ApiException.badRequest("report.project." + e.getKey() + " must be a list of at most "
                        + MAX_PACKAGES + " package URLs");
            }
            List<String> purls = new ArrayList<>();
            for (Object o : list) {
                if (!(o instanceof String purl) || purl.length() > 512 || !PURL.matcher(purl).matches()) {
                    throw ApiException.badRequest("report.project." + e.getKey() + " has an invalid package URL");
                }
                purls.add(purl);
            }
            out.put(e.getValue(), purls);
        }
        return out;
    }

    /** Typed, bounded accessors over one untrusted finding object. */
    private record Fields(Map<String, Object> map, String at) {
        String str(String k, int max, boolean required) {
            Object v = map.get(k);
            if (v == null) {
                if (required) {
                    throw ApiException.badRequest(at + "." + k + " is required");
                }
                return null;
            }
            if (!(v instanceof String s)) {
                throw ApiException.badRequest(at + "." + k + " must be a string");
            }
            return s.length() > max ? s.substring(0, max) : s;
        }

        Long integer(String k, boolean required, long min) {
            Object v = map.get(k);
            if (v == null && !required) {
                return null;
            }
            if (!(v instanceof Integer || v instanceof Long) || ((Number) v).longValue() < min
                    || ((Number) v).longValue() > Integer.MAX_VALUE) {
                throw ApiException.badRequest(at + "." + k + " must be an integer >= " + min);
            }
            return ((Number) v).longValue();
        }

        double num(String k) {
            if (!(map.get(k) instanceof Number n)) {
                throw ApiException.badRequest(at + "." + k + " must be a number");
            }
            return n.doubleValue();
        }
    }
}
