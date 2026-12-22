package com.acme.ledger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;

class ArchiveKeyWrapperTest {
    @Test
    void wrapAndUnwrap() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(3072);
        KeyPair recipient = rsa.generateKeyPair();
        KeyGenerator aes = KeyGenerator.getInstance("AES");
        aes.init(256);
        SecretKey key = aes.generateKey();
        byte[] wrapped = ArchiveKeyWrapper.wrap(key, recipient.getPublic());
        assertArrayEquals(key.getEncoded(), ArchiveKeyWrapper.unwrap(wrapped, recipient.getPrivate()).getEncoded());
    }
}
