package com.acme.payments.crypto;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public class CardDataEncryptor {
    private static final String AES_MODE = "AES/GCM/NoPadding";

    public byte[] wrapPanForHsm(PublicKey hsmKey, byte[] pan) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(CryptoConstants.RSA_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, hsmKey);
        return cipher.doFinal(pan);
    }

    public byte[] encryptRecord(SecretKey key, byte[] iv, byte[] data) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(AES_MODE);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return cipher.doFinal(data);
    }

    public SecretKey newDataKey() throws GeneralSecurityException {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        return keyGen.generateKey();
    }
}
