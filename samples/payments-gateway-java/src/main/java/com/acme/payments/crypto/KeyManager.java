package com.acme.payments.crypto;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;

/**
 * Manages signing keys for the payment gateway.
 * Partner banks still require RSA signatures on settlement files.
 */
public class KeyManager {

    public KeyPair generateSigningKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(CryptoConstants.RSA_KEY_BITS);
        return generator.generateKeyPair();
    }

    public KeyPair generateSessionKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        ECGenParameterSpec spec = new ECGenParameterSpec("secp256r1");
        kpg.initialize(spec);
        return kpg.generateKeyPair();
    }
}
