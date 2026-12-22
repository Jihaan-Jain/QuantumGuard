package dev.quantumguard.pqclab.jose;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * JWS (RFC 7515). Compact serialization for single signatures. General JSON serialization for the hybrid
 * migration mode: ONE payload signed by several keys (e.g. RS256 + ML-DSA-65), each with its own protected header.
 */
public final class Jws {
    public static final int MAX_TOKEN_CHARS = 64 * 1024;
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final TypeReference<LinkedHashMap<String, Object>> MAP = new TypeReference<>() {
    };

    /** One signature as received: header fields plus the exact bytes it signs. */
    public record Part(Map<String, Object> header, byte[] signingInput, byte[] signature) {
    }

    public record Parsed(byte[] payload, List<Part> parts, boolean jsonSerialization) {
    }

    private Jws() {
    }

    public static String signCompact(SigningKey key, byte[] payload) {
        String header = B64.enc(json(header(key)));
        String body = B64.enc(payload);
        return header + "." + body + "." + B64.enc(sign(key, header + "." + body));
    }

    public static String signGeneral(List<SigningKey> keys, byte[] payload) {
        String body = B64.enc(payload);
        List<Map<String, Object>> sigs = new ArrayList<>();
        for (SigningKey k : keys) {
            String header = B64.enc(json(header(k)));
            sigs.add(Map.of("protected", header, "signature", B64.enc(sign(k, header + "." + body))));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("payload", body);
        out.put("signatures", sigs);
        return new String(json(out), StandardCharsets.UTF_8);
    }

    /** Structural parse only. No signature is trusted here: see TokenVerifier. */
    public static Parsed parse(String token) {
        if (token == null || token.isBlank() || token.length() > MAX_TOKEN_CHARS) {
            throw new IllegalArgumentException("token missing or too large");
        }
        String t = token.strip();
        try {
            if (t.startsWith("{")) {
                Map<String, Object> m = JSON.readValue(t, MAP);
                if (!(m.get("payload") instanceof String body) || !(m.get("signatures") instanceof List<?> sigs)
                        || sigs.isEmpty() || sigs.size() > 4) {
                    throw new IllegalArgumentException("malformed JWS JSON");
                }
                List<Part> parts = new ArrayList<>();
                for (Object o : sigs) {
                    if (!(o instanceof Map<?, ?> s) || !(s.get("protected") instanceof String h)
                            || !(s.get("signature") instanceof String sig) || s.containsKey("header")) {
                        throw new IllegalArgumentException("malformed signature entry (unprotected headers not accepted)");
                    }
                    parts.add(new Part(JSON.readValue(B64.dec(h), MAP), ascii(h + "." + body), B64.dec(sig)));
                }
                return new Parsed(B64.dec(body), parts, true);
            }
            String[] p = t.split("\\.", -1);
            if (p.length != 3) {
                throw new IllegalArgumentException("compact JWS must have 3 parts");
            }
            return new Parsed(B64.dec(p[1]), List.of(new Part(JSON.readValue(B64.dec(p[0]), MAP),
                    ascii(p[0] + "." + p[1]), B64.dec(p[2]))), false);
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("malformed JWS");
        }
    }

    public static boolean verify(SigningKey.VerificationKey key, Part part) {
        try {
            Signature s = key.alg().newSignature();
            s.initVerify(key.publicKey());
            s.update(part.signingInput());
            return s.verify(part.signature());
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;   // wrong length / encoding is just an invalid signature
        }
    }

    private static Map<String, Object> header(SigningKey k) {
        Map<String, Object> h = new LinkedHashMap<>();
        h.put("alg", k.alg().joseName());
        h.put("kid", k.kid());
        h.put("typ", "JWT");
        return h;
    }

    private static byte[] sign(SigningKey key, String signingInput) {
        try {
            Signature s = key.alg().newSignature();
            s.initSign(key.keyPair().getPrivate());
            s.update(ascii(signingInput));
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("signing failed: " + key.alg().joseName(), e);
        }
    }

    static byte[] json(Object o) {
        try {
            return JSON.writeValueAsBytes(o);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }
}
