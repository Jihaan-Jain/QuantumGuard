package dev.quantumguard.pqclab.jose;

import java.util.Base64;

/** base64url without padding (RFC 7515 §2). */
public final class B64 {
    private B64() {
    }

    public static String enc(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    /** Strict: rejects padding and non-url characters, so one token has exactly one encoding. */
    public static byte[] dec(String s) {
        if (s == null || !s.matches("[A-Za-z0-9_-]*")) {
            throw new IllegalArgumentException("not base64url");
        }
        return Base64.getUrlDecoder().decode(s);
    }
}
