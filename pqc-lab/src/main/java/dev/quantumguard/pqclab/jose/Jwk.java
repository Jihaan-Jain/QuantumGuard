package dev.quantumguard.pqclab.jose;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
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
import java.util.Map;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

/**
 * Public JWKs. RSA/EC per RFC 7518, Ed25519 as OKP per RFC 8037, ML-DSA as "AKP" with the raw FIPS 204
 * public key in "pub" per draft-ietf-cose-dilithium. Only public parts are ever exported.
 */
public final class Jwk {
    private static final Map<JwsAlgorithm, String> ML_DSA_OID = Map.of(
            JwsAlgorithm.ML_DSA_44, "2.16.840.1.101.3.4.3.17",
            JwsAlgorithm.ML_DSA_65, "2.16.840.1.101.3.4.3.18",
            JwsAlgorithm.ML_DSA_87, "2.16.840.1.101.3.4.3.19");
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

    /** Import a public JWK. The alg is required: keys are pinned to one algorithm. */
    public static SigningKey.VerificationKey fromJwk(Map<String, Object> m) {
        JwsAlgorithm alg = JwsAlgorithm.fromJose(String.valueOf(m.get("alg")))
                .orElseThrow(() -> new IllegalArgumentException("unsupported or missing alg"));
        String kid = String.valueOf(m.get("kid"));
        try {
            PublicKey pub = switch (alg) {
                case RS256, PS256 -> KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(
                        new BigInteger(1, B64.dec((String) m.get("n"))), new BigInteger(1, B64.dec((String) m.get("e")))));
                case ES256 -> {
                    AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
                    p.init(new ECGenParameterSpec("secp256r1"));
                    yield KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(
                            new BigInteger(1, B64.dec((String) m.get("x"))), new BigInteger(1, B64.dec((String) m.get("y")))),
                            p.getParameterSpec(ECParameterSpec.class)));
                }
                case EDDSA -> KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(
                        concat(ED25519_SPKI_PREFIX, B64.dec((String) m.get("x")))));
                case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> KeyFactory.getInstance("ML-DSA").generatePublic(
                        new X509EncodedKeySpec(new SubjectPublicKeyInfo(new AlgorithmIdentifier(
                                new ASN1ObjectIdentifier(ML_DSA_OID.get(alg))), B64.dec((String) m.get("pub"))).getEncoded()));
            };
            return new SigningKey.VerificationKey(kid, alg, pub);
        } catch (Exception e) {
            throw new IllegalArgumentException("invalid " + alg.joseName() + " JWK: " + e.getClass().getSimpleName());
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
