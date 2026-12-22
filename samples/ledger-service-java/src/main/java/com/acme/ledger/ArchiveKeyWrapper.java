package com.acme.ledger;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;

/** Wraps the per-archive AES key for the archive recipient. */
public final class ArchiveKeyWrapper {
    private static final String WRAP = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    private ArchiveKeyWrapper() {
    }

    public static byte[] wrap(SecretKey archiveKey, PublicKey recipient) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(WRAP);
        cipher.init(Cipher.WRAP_MODE, recipient);
        return cipher.wrap(archiveKey);
    }

    public static SecretKey unwrap(byte[] wrapped, PrivateKey recipient) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(WRAP);
        cipher.init(Cipher.UNWRAP_MODE, recipient);
        return (SecretKey) cipher.unwrap(wrapped, "AES", Cipher.SECRET_KEY);
    }
}
