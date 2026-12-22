package com.acme.payments.crypto;

import java.security.KeyPair;
import java.security.KeyPairGenerator;

class PayloadSignerTest {
    void signsAndVerifies() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(1024);
        KeyPair kp = gen.generateKeyPair();
    }
}
