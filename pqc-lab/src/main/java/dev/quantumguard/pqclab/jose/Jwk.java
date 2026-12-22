package dev.quantumguard.pqclab.jose;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

/**
 * Public JWKs. RSA/EC per RFC 7518, Ed25519 as OKP per RFC 8037, ML-DSA as "AKP" with the raw FIPS 204
 * public key in "pub" per RFC 9964 (May 2026). Only public parts are ever exported, and import refuses any JWK
 * that carries private members. RFC 9964 §3 makes "alg" REQUIRED for AKP keys; this lab requires it for every key
 * type, so each key is pinned to one algorithm.
 */
public final class Jwk {
    private static final Map<JwsAlgorithm, String> ML_DSA_OID = Map.of(
            JwsAlgorithm.ML_DSA_44, "2.16.840.1.101.3.4.3.17",
            JwsAlgorithm.ML_DSA_65, "2.16.840.1.101.3.4.3.18",
            JwsAlgorithm.ML_DSA_87, "2.16.840.1.101.3.4.3.19");
    /** FIPS 204 Table 2 / RFC 9964 Table 1 public key sizes. */
    private static final Map<JwsAlgorithm, Integer> ML_DSA_PUB_BYTES = Map.of(
            JwsAlgorithm.ML_DSA_44, 1312, JwsAlgorithm.ML_DSA_65, 1952, JwsAlgorithm.ML_DSA_87, 2592);
    /** Private members of RSA/EC/OKP (RFC 7518, RFC 8037), symmetric "k", and AKP "priv" (RFC 9964). */
    private static final Set<String> PRIVATE_MEMBERS = Set.of("d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv");
    /** RFC 7638 §3.2 required members per key type; AKP from RFC 9964 §6, OKP from RFC 8037 §2. */
    private static final Map<String, List<String>> THUMBPRINT_MEMBERS = Map.of(
            "RSA", List.of("e", "kty", "n"),
            "EC", List.of("crv", "kty", "x", "y"),
            "OKP", List.of("crv", "kty", "x"),
            "AKP", List.of("alg", "kty", "pub"));
    private static final byte[] ED25519_SPKI_PREFIX = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};

    private Jwk() {
    }

    public static Map<String, Object> toJwk(SigningKey.VerificationKey k) {
        Map<String, Object> m = new LinkedHashMap<>();
        PublicKey pub = k.publicKey();
        switch (k.alg()) {
            case RS256, PS256 -> {
                var rsa = (RSAPublicKey) pub;
                m.put("kty", "RSA");
                m.put("n", B64.enc(unsigned(rsa.getModulus(), 0)));
                m.put("e", B64.enc(unsigned(rsa.getPublicExponent(), 0)));
            }
            case ES256 -> {
                ECPoint w = ((ECPublicKey) pub).getW();
                m.put("kty", "EC");
                m.put("crv", "P-256");
                m.put("x", B64.enc(unsigned(w.getAffineX(), 32)));
                m.put("y", B64.enc(unsigned(w.getAffineY(), 32)));
            }
            case EDDSA -> {
                m.put("kty", "OKP");
                m.put("crv", "Ed25519");
                m.put("x", B64.enc(rawSpki(pub.getEncoded())));
            }
            case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> {
                m.put("kty", "AKP");
                m.put("pub", B64.enc(rawSpki(pub.getEncoded())));
            }
        }
        m.put("kid", k.kid());
        m.put("use", "sig");
        m.put("alg", k.alg().joseName());
        return m;
    }

    public static String kty(JwsAlgorithm alg) {
        return switch (alg) {
            case RS256, PS256 -> "RSA";
            case ES256 -> "EC";
            case EDDSA -> "OKP";
            case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> "AKP";
        };
    }

    /**
     * Import a public JWK. Refused: a missing or unknown alg, a kty that does not belong to that alg, any private
     * member, a wrong curve, and key material of the wrong length (RFC 9964 §7.3: validate algorithm parameters).
     */
    public static SigningKey.VerificationKey fromJwk(Map<String, Object> m) {
        JwsAlgorithm alg = JwsAlgorithm.fromJose(String.valueOf(m.get("alg")))
                .orElseThrow(() -> new IllegalArgumentException("unsupported or missing alg"));
        if (!kty(alg).equals(m.get("kty"))) {
            throw new IllegalArgumentException("kty " + m.get("kty") + " does not match alg " + alg.joseName());
        }
        if (m.keySet().stream().anyMatch(PRIVATE_MEMBERS::contains)) {
            throw new IllegalArgumentException("JWK contains private key material; refusing to import it as a public key");
        }
        String kid = String.valueOf(m.get("kid"));
        try {
            PublicKey pub = switch (alg) {
                case RS256, PS256 -> KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(
                        new BigInteger(1, B64.dec((String) m.get("n"))), new BigInteger(1, B64.dec((String) m.get("e")))));
                case ES256 -> {
                    if (!"P-256".equals(m.get("crv")) || B64.dec((String) m.get("x")).length != 32
                            || B64.dec((String) m.get("y")).length != 32) {
                        throw new IllegalArgumentException("ES256 needs a P-256 key with 32-byte coordinates");
                    }
                    AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
                    p.init(new ECGenParameterSpec("secp256r1"));
                    yield KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(
                            new BigInteger(1, B64.dec((String) m.get("x"))), new BigInteger(1, B64.dec((String) m.get("y")))),
                            p.getParameterSpec(ECParameterSpec.class)));
                }
                case EDDSA -> {
                    byte[] x = B64.dec((String) m.get("x"));
                    if (!"Ed25519".equals(m.get("crv")) || x.length != 32) {
                        throw new IllegalArgumentException("EdDSA needs an Ed25519 key of 32 bytes");
                    }
                    yield KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(concat(ED25519_SPKI_PREFIX, x)));
                }
                case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> {
                    byte[] raw = B64.dec((String) m.get("pub"));
                    if (raw.length != ML_DSA_PUB_BYTES.get(alg)) {
                        throw new IllegalArgumentException(alg.joseName() + " pub must be " + ML_DSA_PUB_BYTES.get(alg)
                                + " bytes, got " + raw.length);
                    }
                    yield KeyFactory.getInstance("ML-DSA").generatePublic(new X509EncodedKeySpec(new SubjectPublicKeyInfo(
                            new AlgorithmIdentifier(new ASN1ObjectIdentifier(ML_DSA_OID.get(alg))), raw).getEncoded()));
                }
            };
            return new SigningKey.VerificationKey(kid, alg, pub);
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("invalid " + alg.joseName() + " JWK: " + e.getClass().getSimpleName());
        }
    }

    /**
     * RFC 7638 JWK thumbprint: SHA-256 over the required members only, in lexicographic order, with no whitespace.
     * All member values are base64url or fixed ASCII names, so no JSON escaping is needed.
     */
    public static String thumbprint(Map<String, Object> jwk) {
        List<String> members = THUMBPRINT_MEMBERS.get(String.valueOf(jwk.get("kty")));
        if (members == null) {
            throw new IllegalArgumentException("no thumbprint definition for kty " + jwk.get("kty"));
        }
        StringBuilder json = new StringBuilder("{");
        for (String name : members) {
            Object v = jwk.get(name);
            if (!(v instanceof String str) || !str.matches("[A-Za-z0-9_.\\-]+")) {
                throw new IllegalArgumentException("thumbprint member " + name + " missing or not a plain string");
            }
            json.append(json.length() > 1 ? "," : "").append('"').append(name).append("\":\"").append(str).append('"');
        }
        try {
            return B64.enc(MessageDigest.getInstance("SHA-256").digest(json.append('}').toString()
                    .getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] rawSpki(byte[] spki) {
        return SubjectPublicKeyInfo.getInstance(spki).getPublicKeyData().getBytes();
    }

    private static byte[] unsigned(BigInteger v, int len) {
        byte[] b = v.toByteArray();
        if (b.length > 1 && b[0] == 0) {
            b = Arrays.copyOfRange(b, 1, b.length);
        }
        if (len > 0 && b.length < len) {
            byte[] p = new byte[len];
            System.arraycopy(b, 0, p, len - b.length, b.length);
            b = p;
        }
        return b;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] r = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }
}
