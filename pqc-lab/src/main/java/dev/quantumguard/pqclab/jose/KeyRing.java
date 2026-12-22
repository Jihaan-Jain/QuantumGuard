package dev.quantumguard.pqclab.jose;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.security.SecureRandom;
import org.springframework.stereotype.Component;

/**
 * One key per algorithm, generated in memory at startup. Lab only: keys die with the process. A real issuer
 * keeps signing keys in a KMS/HSM, and HSM support for ML-DSA is still limited (see docs/PQC_LAB.md).
 */
@Component
public class KeyRing {
    private final Map<String, SigningKey> byKid = new LinkedHashMap<>();
    private final Map<JwsAlgorithm, SigningKey> byAlg = new LinkedHashMap<>();

    public KeyRing() {
        SecureRandom rnd = new SecureRandom();
        for (JwsAlgorithm alg : JwsAlgorithm.values()) {
            byte[] id = new byte[4];
            rnd.nextBytes(id);
            var key = new SigningKey(alg.joseName().toLowerCase() + "-" + HexFormat.of().formatHex(id), alg,
                    alg.generateKeyPair());
            byKid.put(key.kid(), key);
            byAlg.put(alg, key);
        }
    }

    public SigningKey forAlgorithm(JwsAlgorithm alg) {
        return byAlg.get(alg);
    }

    public Optional<SigningKey.VerificationKey> verificationKey(String kid) {
        return Optional.ofNullable(byKid.get(kid)).map(SigningKey::verificationKey);
    }

    public List<Map<String, Object>> jwks() {
        return byKid.values().stream().map(k -> Jwk.toJwk(k.verificationKey())).toList();
    }

    public List<JwsAlgorithm> algorithms() {
        return Arrays.asList(JwsAlgorithm.values());
    }
}
