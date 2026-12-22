package dev.quantumguard.pqclab.jose;

import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;
import java.util.Optional;

/**
 * JWS algorithms in the lab. Classical names are from RFC 7518 / RFC 8037; ML-DSA names are from RFC 9964
 * (May 2026): pure ML-DSA with an empty context string, verified against the RFC's own test vectors.
 */
public enum JwsAlgorithm {
    RS256("RS256", "RSA", false),
    PS256("PS256", "RSA", false),
    ES256("ES256", "EC", false),
    EDDSA("EdDSA", "Ed25519", false),
    ML_DSA_44("ML-DSA-44", "ML-DSA-44", true),
    ML_DSA_65("ML-DSA-65", "ML-DSA-65", true),
    ML_DSA_87("ML-DSA-87", "ML-DSA-87", true);

    private final String joseName;
    private final String keyAlgorithm;
    private final boolean postQuantum;

    JwsAlgorithm(String joseName, String keyAlgorithm, boolean postQuantum) {
        this.joseName = joseName;
        this.keyAlgorithm = keyAlgorithm;
        this.postQuantum = postQuantum;
    }

    public String joseName() { return joseName; }

    /** JCA key algorithm name, as used by KeyPairGenerator and KeyFactory. */
    public String keyAlgorithm() { return keyAlgorithm; }
    public boolean postQuantum() { return postQuantum; }

    public static Optional<JwsAlgorithm> fromJose(String name) {
        return Arrays.stream(values()).filter(a -> a.joseName.equals(name)).findFirst();
    }

    public KeyPair generateKeyPair() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance(keyAlgorithm);
            switch (this) {
                case RS256, PS256 -> g.initialize(2048);    // the common legacy baseline being migrated from
                case ES256 -> g.initialize(new ECGenParameterSpec("secp256r1"));
                default -> { }   // Ed25519 and ML-DSA parameter sets are fixed by name
            }
            return g.generateKeyPair();
        } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
            throw new IllegalStateException(keyAlgorithm + " unavailable on " + Runtime.version()
                    + " (ML-DSA needs JDK 24+)", e);
        }
    }

    /** A fresh JCA Signature configured exactly as JOSE requires for this algorithm. */
    public Signature newSignature() {
        try {
            return switch (this) {
                case RS256 -> Signature.getInstance("SHA256withRSA");
                case PS256 -> {
                    Signature s = Signature.getInstance("RSASSA-PSS");
                    s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                    yield s;
                }
                // JWS wants raw R||S (RFC 7518 §3.4), not DER: the JDK's P1363 format gives exactly that
                case ES256 -> Signature.getInstance("SHA256withECDSAinP1363Format");
                case EDDSA -> Signature.getInstance("Ed25519");
                // pure ML-DSA, empty context string (FIPS 204 §5.2)
                case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> Signature.getInstance(keyAlgorithm);
            };
        } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
            throw new IllegalStateException(joseName + " unavailable on " + Runtime.version(), e);
        }
    }
}
