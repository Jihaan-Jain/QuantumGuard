package dev.quantumguard.pqclab.web;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.quantumguard.pqclab.LabProperties;
import dev.quantumguard.pqclab.jose.Jws;
import dev.quantumguard.pqclab.jose.KeyRing;
import dev.quantumguard.pqclab.verify.TokenVerifier;
import dev.quantumguard.pqclab.verify.VerificationPolicy;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;

@Service
public class TokenService {
    /** CLASSIC = today's RS256; HYBRID = one payload signed by both (JWS JSON); PQC = ML-DSA only. */
    public enum Mode { CLASSIC, HYBRID, PQC }

    public record Issued(Mode mode, String serialization, int chars, String token) {
    }

    private static final Set<String> RESERVED = Set.of("iss", "sub", "iat", "nbf", "exp", "jti");
    private final KeyRing keys;
    private final LabProperties props;
    private final Clock clock;
    private final ObjectMapper json;

    public TokenService(KeyRing keys, LabProperties props, Clock clock, ObjectMapper json) {
        this.keys = keys;
        this.props = props;
        this.clock = clock;
        this.json = json;
    }

    public Issued issue(String subject, Mode mode, Map<String, Object> extra) {
        if (extra != null && extra.keySet().stream().anyMatch(RESERVED::contains)) {
            throw new IllegalArgumentException("registered claims are set by the issuer: " + RESERVED);
        }
        Instant now = clock.instant();
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", props.issuer());
        claims.put("sub", subject);
        claims.put("iat", now.getEpochSecond());
        claims.put("nbf", now.getEpochSecond());
        claims.put("exp", now.plus(props.tokenTtl()).getEpochSecond());
        claims.put("jti", UUID.randomUUID().toString());
        if (extra != null) {
            claims.putAll(extra);
        }
        byte[] payload;
        try {
            payload = json.writeValueAsBytes(claims);
        } catch (Exception e) {
            throw new IllegalArgumentException("claims are not serialisable");
        }
        var classical = keys.forAlgorithm(props.classicalAlgorithm());
        var pq = keys.forAlgorithm(props.postQuantumAlgorithm());
        String token = switch (mode) {
            case CLASSIC -> Jws.signCompact(classical, payload);
            case PQC -> Jws.signCompact(pq, payload);
            case HYBRID -> Jws.signGeneral(List.of(classical, pq), payload);
        };
        return new Issued(mode, mode == Mode.HYBRID ? "JWS JSON (RFC 7515 §7.2.1)" : "JWS compact", token.length(),
                token);
    }

    public TokenVerifier verifier() {
        return new TokenVerifier(keys::verificationKey, new VerificationPolicy(EnumSet.allOf(
                dev.quantumguard.pqclab.jose.JwsAlgorithm.class), props.classicalCutoff(), props.requirePostQuantum(),
                props.issuer(), Duration.ofSeconds(30)), clock);
    }
}
