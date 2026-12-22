package dev.quantumguard.api.risk;

import dev.quantumguard.api.repository.CodeRepository.Criticality;
import dev.quantumguard.api.repository.CodeRepository.Sensitivity;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Explainable risk rules (docs/RISK_MODEL.md). Pure and deterministic: the same facts always give the same
 * score, and every point is a {@link Factor} with a plain-language reason. Weights are a written policy,
 * not a learned or "true" probability. They rank work; they do not measure likelihood.
 */
public final class RiskModel {

    public enum Band { NONE, LOW, MEDIUM, HIGH, CRITICAL }

    /** What the crypto protects. Harvest-now-decrypt-later only threatens confidentiality. */
    public enum Role { CONFIDENTIALITY, INTEGRITY, UNKNOWN }

    public record Factor(String code, int points, String reason) {
    }

    /** Mosca's inequality: data shelf life x + migration time y versus years z until the policy deadline. */
    public record Mosca(int retentionYears, int migrationYears, int yearsToDeadline, int deadlineYear) {
        public boolean exceeded() {
            return retentionYears + migrationYears > yearsToDeadline;
        }
    }

    public record Assessment(int score, Band band, Role role, List<Factor> factors) {
    }

    public record FindingFacts(String usageKind, String context, String quantumStatus, String primitive,
                               String operation, String algorithm, String resolution, String triageState,
                               LocalDate certificateNotAfter) {
    }

    /**
     * Context a finding is judged in. For a shared library this is the most demanding context among the
     * library itself and every repository that depends on it (its data flows through the library);
     * {@code sources} names where each value came from when it was inherited.
     */
    public record Context(Criticality criticality, Sensitivity sensitivity, boolean internetFacing,
                          Mosca mosca, int transitiveDependents, Map<String, String> sources) {
        String from(String attribute) {
            String s = sources.get(attribute);
            return s == null ? "" : " (inherited from " + s + ")";
        }
    }

    static final Set<String> SCORED_KINDS = Set.of("ACTIVE_USAGE", "CONFIGURATION", "CERTIFICATE", "KEY_MATERIAL");
    private static final Set<String> CONFIDENTIALITY_PRIMITIVES =
            Set.of("pke", "kem", "key-agree", "ae", "block-cipher", "stream-cipher");
    private static final Set<String> INTEGRITY_PRIMITIVES = Set.of("signature", "mac", "hash");
    private static final Map<String, Integer> BASE = Map.of(
            "CLASSICALLY_WEAK", 45, "QUANTUM_VULNERABLE", 35, "CONTEXT_DEPENDENT", 15, "UNKNOWN", 15);
    private static final Map<Sensitivity, Integer> SENSITIVITY = Map.of(
            Sensitivity.PUBLIC, 0, Sensitivity.INTERNAL, 4, Sensitivity.CONFIDENTIAL, 8, Sensitivity.RESTRICTED, 12);
    private static final Map<Criticality, Integer> CRITICALITY = Map.of(
            Criticality.LOW, 0, Criticality.MEDIUM, 3, Criticality.HIGH, 6, Criticality.CRITICAL, 9);
    static final int HNDL_EXCEEDED = 20;
    static final int HNDL_WITHIN = 5;
    static final int LONG_LIVED_CERT = 10;
    static final int INTERNET = 8;
    static final int PER_DEPENDENT = 4;
    static final int MAX_DEPENDENTS = 12;

    private RiskModel() {
    }

    public static Role role(FindingFacts f) {
        if ("KEYGEN".equals(f.operation())) {
            return Role.UNKNOWN;              // a key pair can be used to sign or to encrypt
        }
        if ("CERTIFICATE".equals(f.usageKind())) {
            return Role.INTEGRITY;
        }
        String p = f.primitive() == null ? "" : f.primitive();   // Set.of(..).contains(null) throws
        if ("TLS".equals(f.algorithm()) || CONFIDENTIALITY_PRIMITIVES.contains(p)) {
            return Role.CONFIDENTIALITY;
        }
        return INTEGRITY_PRIMITIVES.contains(p) ? Role.INTEGRITY : Role.UNKNOWN;
    }

    public static Assessment assess(FindingFacts f, Context c) {
        List<Factor> factors = new ArrayList<>();
        Role role = role(f);
        if (!SCORED_KINDS.contains(f.usageKind())) {
            return none(role, "NOT_USAGE", f.usageKind() + " is inventory, not a use of cryptography");
        }
        if ("FALSE_POSITIVE".equals(f.triageState())) {
            return none(role, "TRIAGED_FALSE_POSITIVE", "an analyst marked this finding a false positive");
        }
        Integer base = f.quantumStatus() == null ? null : BASE.get(f.quantumStatus());
        if (base == null) {
            return none(role, "NOT_AT_RISK", f.quantumStatus() + ": no migration needed for this algorithm");
        }
        factors.add(new Factor("ALGORITHM", base, switch (f.quantumStatus()) {
            case "CLASSICALLY_WEAK" -> "broken or deprecated today, regardless of quantum computers";
            case "QUANTUM_VULNERABLE" -> "breakable by a cryptographically relevant quantum computer (Shor)";
            default -> "algorithm or parameters not determined statically: assumed at risk until verified";
        }));

        boolean confidentiality = role != Role.INTEGRITY;
        String assumed = role == Role.UNKNOWN ? "use unknown, assumed confidentiality (worst case); " : "";
        if ("QUANTUM_VULNERABLE".equals(f.quantumStatus()) && confidentiality) {
            Mosca m = c.mosca();
            String sum = "data kept " + m.retentionYears() + "y" + c.from("retention") + " + migration "
                    + m.migrationYears() + "y = " + (m.retentionYears() + m.migrationYears()) + "y";
            factors.add(m.exceeded()
                    ? new Factor("HNDL_MOSCA_EXCEEDED", HNDL_EXCEEDED, assumed + sum + " > " + m.yearsToDeadline()
                    + "y left before " + m.deadlineYear() + ": traffic recorded today could be decrypted later")
                    : new Factor("HNDL_WITHIN_WINDOW", HNDL_WITHIN, assumed + sum + " <= " + m.yearsToDeadline()
                    + "y left before " + m.deadlineYear() + ": still must migrate, less urgent"));
        }
        if ("CERTIFICATE".equals(f.usageKind()) && "QUANTUM_VULNERABLE".equals(f.quantumStatus())
                && f.certificateNotAfter() != null && f.certificateNotAfter().getYear() > c.mosca().deadlineYear()) {
            factors.add(new Factor("LONG_LIVED_CERTIFICATE", LONG_LIVED_CERT, "certificate valid until "
                    + f.certificateNotAfter() + ", past the " + c.mosca().deadlineYear() + " deadline"));
        }
        if (confidentiality && SENSITIVITY.get(c.sensitivity()) > 0) {
            factors.add(new Factor("DATA_SENSITIVITY", SENSITIVITY.get(c.sensitivity()),
                    c.sensitivity() + " data" + c.from("sensitivity")));
        }
        if (CRITICALITY.get(c.criticality()) > 0) {
            factors.add(new Factor("BUSINESS_CRITICALITY", CRITICALITY.get(c.criticality()),
                    c.criticality() + " business criticality" + c.from("criticality")));
        }
        if (c.internetFacing()) {
            factors.add(new Factor("INTERNET_FACING", INTERNET, "reachable from the internet" + c.from("exposure")));
        }
        if (c.transitiveDependents() > 0) {
            factors.add(new Factor("BLAST_RADIUS", Math.min(MAX_DEPENDENTS, PER_DEPENDENT * c.transitiveDependents()),
                    "shared code: " + c.transitiveDependents() + " other repositor"
                            + (c.transitiveDependents() == 1 ? "y depends" : "ies depend") + " on it"));
        }
        int score = factors.stream().mapToInt(Factor::points).sum();
        if (!"MAIN".equals(f.context())) {
            int reduced = Math.round(score * 0.25f);
            factors.add(new Factor("NON_PRODUCTION_CODE", reduced - score, f.context()
                    + " code is not shipped: score x0.25"));
            score = reduced;
        }
        if ("UNRESOLVED".equals(f.resolution())) {
            factors.add(new Factor("UNRESOLVED", 0, "algorithm not resolved statically: verify the call chain"));
        }
        if (f.triageState() != null) {
            factors.add(new Factor("TRIAGE_" + f.triageState(), 0, "analyst triage: " + f.triageState()));
        }
        score = Math.min(100, score);
        return new Assessment(score, band(score), role, List.copyOf(factors));
    }

    public static Band band(int score) {
        if (score >= 70) {
            return Band.CRITICAL;
        }
        if (score >= 50) {
            return Band.HIGH;
        }
        if (score >= 30) {
            return Band.MEDIUM;
        }
        return score > 0 ? Band.LOW : Band.NONE;
    }

    private static Assessment none(Role role, String code, String reason) {
        return new Assessment(0, Band.NONE, role, List.of(new Factor(code, 0, reason)));
    }
}
