package dev.quantumguard.pqclab.jose;

import java.security.KeyPair;
import java.security.PublicKey;

/** A key pinned to exactly one algorithm: the verifier never lets a token header choose a different one. */
public record SigningKey(String kid, JwsAlgorithm alg, KeyPair keyPair) {
    public PublicKey publicKey() {
        return keyPair.getPublic();
    }

    public VerificationKey verificationKey() {
        return new VerificationKey(kid, alg, keyPair.getPublic());
    }

    public record VerificationKey(String kid, JwsAlgorithm alg, PublicKey publicKey) {
    }
}
