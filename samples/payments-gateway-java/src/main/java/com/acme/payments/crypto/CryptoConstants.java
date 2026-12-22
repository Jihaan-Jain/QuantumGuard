package com.acme.payments.crypto;

public final class CryptoConstants {
    public static final String SIGNATURE_ALG = "SHA256withRSA";
    public static final String RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    public static final int RSA_KEY_BITS = 2048;

    private CryptoConstants() {
    }
}
