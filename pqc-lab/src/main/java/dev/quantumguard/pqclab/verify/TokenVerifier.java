package dev.quantumguard.pqclab.verify;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.quantumguard.pqclab.jose.Jws;
import dev.quantumguard.pqclab.jose.JwsAlgorithm;
import dev.quantumguard.pqclab.jose.SigningKey.VerificationKey;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

/**
 * Verifies JWTs under a {@link VerificationPolicy}. Order matters and is deliberate:
 * every signature must be structurally acceptable (known kid, alg pinned to that key, allowed, no crit),
 * every signature must verify (one bad signature fails the token), then the migration policy decides whether
 * a classical-only token is still acceptable, and only then are claims read.
 */
public final class TokenVerifier {

    public record SignatureCheck(String kid, String alg, boolean postQuantum, boolean valid) {
    }

    public record Result(boolean valid, String reason, List<SignatureCheck> signatures, Map<String, Object> claims) {
        static Result reject(String reason, List<SignatureCheck> sigs) {
            return new Result(false, reason, sigs, Map.of());
        }
    }

    private static final ObjectMapper JSON = new ObjectMapper();
    private final Function<String, Optional<VerificationKey>> keys;
    private final VerificationPolicy policy;
    private final Clock clock;

    public TokenVerifier(Function<String, Optional<VerificationKey>> keys, VerificationPolicy policy, Clock clock) {
        this.keys = keys;
        this.policy = policy;
        this.clock = clock;
    }

    public Result verify(String token) {
        Jws.Parsed parsed;
        try {
            parsed = Jws.parse(token);
        } catch (IllegalArgumentException e) {
            return Result.reject(e.getMessage(), List.of());
        }
        List<SignatureCheck> checks = new ArrayList<>();
        for (Jws.Part part : parsed.parts()) {
            Object alg = part.header().get("alg");
            Object kid = part.header().get("kid");
            if (part.header().containsKey("crit")) {
                return Result.reject("unsupported critical header (RFC 7515 §4.1.11)", checks);
            }
            if (!(alg instanceof String a) || !(kid instanceof String k)) {
                return Result.reject("every signature needs alg and kid", checks);
            }
            Optional<JwsAlgorithm> named = JwsAlgorithm.fromJose(a);
            if (named.isEmpty() || !policy.allowed().contains(named.get())) {
                return Result.reject("algorithm not allowed: " + a, checks);
            }
            Optional<VerificationKey> key = keys.apply(k);
            if (key.isEmpty()) {
                return Result.reject("unknown kid: " + k, checks);
            }
            if (key.get().alg() != named.get()) {      // header cannot choose the algorithm for a key
                return Result.reject("alg " + a + " does not match key " + k + " (pinned to "
                        + key.get().alg().joseName() + ")", checks);
            }
            boolean ok = Jws.verify(key.get(), part);
            checks.add(new SignatureCheck(k, a, named.get().postQuantum(), ok));
            if (!ok) {
                return Result.reject("signature invalid: " + k, checks);
            }
        }
        Instant now = clock.instant();
        boolean hasPq = checks.stream().anyMatch(SignatureCheck::postQuantum);
        if (!hasPq && policy.postQuantumRequiredAt(now)) {
            return Result.reject(policy.requirePostQuantum() ? "post-quantum signature required"
                    : "classical-only tokens are not accepted after " + policy.classicalCutoff(), checks);
        }
        Map<String, Object> claims;
        try {
            claims = JSON.readValue(parsed.payload(), new TypeReference<>() {
            });
        } catch (Exception e) {
            return Result.reject("payload is not a JSON object", checks);
        }
        if (!(claims.get("exp") instanceof Number exp)) {
            return Result.reject("exp is required", checks);
        }
        if (now.minus(policy.leeway()).getEpochSecond() >= exp.longValue()) {
            return Result.reject("token expired", checks);
        }
        if (claims.get("nbf") instanceof Number nbf && now.plus(policy.leeway()).getEpochSecond() < nbf.longValue()) {
            return Result.reject("token not yet valid", checks);
        }
        if (policy.issuer() != null && !policy.issuer().equals(claims.get("iss"))) {
            return Result.reject("unexpected issuer", checks);
        }
        return new Result(true, "ok", checks, claims);
    }
}
