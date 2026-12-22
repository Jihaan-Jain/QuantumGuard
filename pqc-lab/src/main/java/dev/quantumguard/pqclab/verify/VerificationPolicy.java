package dev.quantumguard.pqclab.verify;

import dev.quantumguard.pqclab.jose.JwsAlgorithm;
import java.time.Duration;
import java.time.Instant;
import java.util.Set;

/**
 * What a verifier accepts during migration.
 *
 * @param allowed          algorithms accepted at all (never "none")
 * @param classicalCutoff  after this instant a token must carry a valid post-quantum signature; null = not yet
 * @param requirePostQuantum require a post-quantum signature now, regardless of the cutoff
 * @param issuer           expected "iss"
 * @param leeway           clock skew tolerated for exp/nbf
 */
public record VerificationPolicy(Set<JwsAlgorithm> allowed, Instant classicalCutoff, boolean requirePostQuantum,
                                 String issuer, Duration leeway) {
    public boolean postQuantumRequiredAt(Instant now) {
        return requirePostQuantum || (classicalCutoff != null && !now.isBefore(classicalCutoff));
    }
}
