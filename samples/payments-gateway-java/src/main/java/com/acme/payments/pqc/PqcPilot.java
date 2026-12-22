package com.acme.payments.pqc;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.NamedParameterSpec;

/** Pilot of FIPS 204 signatures (requires JDK 24+). */
public class PqcPilot {
    public KeyPair generate() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("ML-DSA");
        g.initialize(NamedParameterSpec.ML_DSA_65);
        return g.generateKeyPair();
    }
}
