package dev.quantumguard.api;

import static dev.quantumguard.api.repository.CodeRepository.Criticality.CRITICAL;
import static dev.quantumguard.api.repository.CodeRepository.Criticality.LOW;
import static dev.quantumguard.api.repository.CodeRepository.Sensitivity.PUBLIC;
import static dev.quantumguard.api.repository.CodeRepository.Sensitivity.RESTRICTED;
import static org.assertj.core.api.Assertions.assertThat;

import dev.quantumguard.api.risk.RiskModel;
import dev.quantumguard.api.risk.RiskModel.Band;
import dev.quantumguard.api.risk.RiskModel.Context;
import dev.quantumguard.api.risk.RiskModel.Factor;
import dev.quantumguard.api.risk.RiskModel.FindingFacts;
import dev.quantumguard.api.risk.RiskModel.Mosca;
import dev.quantumguard.api.risk.RiskModel.Role;
import java.time.LocalDate;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Each rule in docs/RISK_MODEL.md, including the worked examples quoted there. */
class RiskModelTest {

    // payments-like context: CRITICAL, RESTRICTED, internet-facing, 10y retention, 3y migration, 9y to 2035
    private static final Context PAYMENTS = new Context(CRITICAL, RESTRICTED, true, new Mosca(10, 3, 9, 2035), 0,
            Map.of());
    private static final Context QUIET = new Context(LOW, PUBLIC, false, new Mosca(0, 3, 9, 2035), 0, Map.of());

    private static FindingFacts usage(String status, String primitive, String operation) {
        return new FindingFacts("ACTIVE_USAGE", "MAIN", status, primitive, operation, "RSA", "LITERAL", null, null);
    }

    private static Map<String, Integer> points(RiskModel.Assessment a) {
        return a.factors().stream().collect(java.util.stream.Collectors.toMap(Factor::code, Factor::points));
    }

    @Test
    void rsaEncryptionOfLongLivedRestrictedDataIsCritical() {
        var a = RiskModel.assess(usage("QUANTUM_VULNERABLE", "pke", "ENCRYPT"), PAYMENTS);
        assertThat(a.role()).isEqualTo(Role.CONFIDENTIALITY);
        assertThat(points(a)).containsExactlyInAnyOrderEntriesOf(Map.of("ALGORITHM", 35, "HNDL_MOSCA_EXCEEDED", 20,
                "DATA_SENSITIVITY", 12, "BUSINESS_CRITICALITY", 9, "INTERNET_FACING", 8));
        assertThat(a.score()).isEqualTo(84);
        assertThat(a.band()).isEqualTo(Band.CRITICAL);
        assertThat(a.factors()).anySatisfy(f -> assertThat(f.reason())
                .contains("data kept 10y + migration 3y = 13y > 9y left before 2035"));
    }

    @Test
    void signaturesGetNoHarvestNowDecryptLaterOrSensitivityPoints() {
        var a = RiskModel.assess(usage("QUANTUM_VULNERABLE", "signature", "SIGN"), PAYMENTS);
        assertThat(a.role()).isEqualTo(Role.INTEGRITY);
        assertThat(points(a)).containsOnlyKeys("ALGORITHM", "BUSINESS_CRITICALITY", "INTERNET_FACING");
        assertThat(a.score()).isEqualTo(52);
        assertThat(a.band()).isEqualTo(Band.HIGH);
    }

    @Test
    void moscaBoundaryIsStrictlyGreaterThan() {
        var equal = new Context(LOW, PUBLIC, false, new Mosca(6, 3, 9, 2035), 0, Map.of());   // 6+3 = 9, not > 9
        assertThat(points(RiskModel.assess(usage("QUANTUM_VULNERABLE", "kem", "ENCAPSULATE"), equal)))
                .containsEntry("HNDL_WITHIN_WINDOW", 5).doesNotContainKey("HNDL_MOSCA_EXCEEDED");
        var over = new Context(LOW, PUBLIC, false, new Mosca(7, 3, 9, 2035), 0, Map.of());
        assertThat(points(RiskModel.assess(usage("QUANTUM_VULNERABLE", "kem", "ENCAPSULATE"), over)))
                .containsEntry("HNDL_MOSCA_EXCEEDED", 20);
    }

    @Test
    void keyGenerationHasUnknownRoleAndIsTreatedAsConfidentialityWorstCase() {
        var a = RiskModel.assess(usage("QUANTUM_VULNERABLE", "pke", "KEYGEN"), PAYMENTS);
        assertThat(a.role()).isEqualTo(Role.UNKNOWN);
        assertThat(a.factors()).anySatisfy(f -> assertThat(f.reason()).startsWith("use unknown, assumed confidentiality"));
    }

    @Test
    void classicallyWeakOutranksQuantumVulnerableAtSameContext() {
        var md5 = RiskModel.assess(usage("CLASSICALLY_WEAK", "hash", "DIGEST"), QUIET);
        var ecdsa = RiskModel.assess(usage("QUANTUM_VULNERABLE", "signature", "SIGN"), QUIET);
        assertThat(md5.score()).isEqualTo(45).isGreaterThan(ecdsa.score());
    }

    @Test
    void testCodeIsScaledDownAndExplained() {
        var f = new FindingFacts("ACTIVE_USAGE", "TEST", "QUANTUM_VULNERABLE", "pke", "ENCRYPT", "RSA", "LITERAL",
                null, null);
        var a = RiskModel.assess(f, PAYMENTS);
        assertThat(a.score()).isEqualTo(21);    // round(84 * 0.25)
        assertThat(points(a)).containsEntry("NON_PRODUCTION_CODE", -63);
    }

    @Test
    void blastRadiusIsCappedAndInheritedContextIsNamed() {
        var lib = new Context(CRITICAL, RESTRICTED, true, new Mosca(10, 3, 9, 2035), 5,
                Map.of("sensitivity", "payments-gateway"));
        var a = RiskModel.assess(usage("QUANTUM_VULNERABLE", "pke", "ENCRYPT"), lib);
        assertThat(points(a)).containsEntry("BLAST_RADIUS", 12);
        assertThat(a.score()).isEqualTo(96);
        assertThat(a.factors()).anySatisfy(f -> assertThat(f.reason())
                .isEqualTo("RESTRICTED data (inherited from payments-gateway)"));
    }

    @Test
    void certificatePastDeadlineIsFlagged() {
        var cert = new FindingFacts("CERTIFICATE", "MAIN", "QUANTUM_VULNERABLE", "pke", "NONE", "RSA", "LITERAL",
                null, LocalDate.of(2037, 1, 1));
        var a = RiskModel.assess(cert, QUIET);
        assertThat(a.role()).isEqualTo(Role.INTEGRITY);
        assertThat(points(a)).containsEntry("LONG_LIVED_CERTIFICATE", 10);
    }

    @Test
    void nothingToDoCasesScoreZeroWithAReason() {
        assertThat(RiskModel.assess(usage("QUANTUM_RESISTANT", "ae", "ENCRYPT"), PAYMENTS).band()).isEqualTo(Band.NONE);
        assertThat(RiskModel.assess(usage("PQC_STANDARD", "signature", "SIGN"), PAYMENTS).score()).isZero();
        var fp = new FindingFacts("ACTIVE_USAGE", "MAIN", "QUANTUM_VULNERABLE", "pke", "ENCRYPT", "RSA", "LITERAL",
                "FALSE_POSITIVE", null);
        assertThat(RiskModel.assess(fp, PAYMENTS).factors().get(0).code()).isEqualTo("TRIAGED_FALSE_POSITIVE");
        var comment = new FindingFacts("COMMENT", "MAIN", "QUANTUM_VULNERABLE", null, null, "RSA", null, null, null);
        assertThat(RiskModel.assess(comment, PAYMENTS).score()).isZero();
    }

    @Test
    void bandsAndCap() {
        assertThat(RiskModel.band(70)).isEqualTo(Band.CRITICAL);
        assertThat(RiskModel.band(69)).isEqualTo(Band.HIGH);
        assertThat(RiskModel.band(30)).isEqualTo(Band.MEDIUM);
        assertThat(RiskModel.band(1)).isEqualTo(Band.LOW);
        var max = new Context(CRITICAL, RESTRICTED, true, new Mosca(30, 3, 9, 2035), 9, Map.of());
        assertThat(RiskModel.assess(usage("QUANTUM_VULNERABLE", "pke", "ENCRYPT"), max).score()).isLessThanOrEqualTo(100);
    }
}
