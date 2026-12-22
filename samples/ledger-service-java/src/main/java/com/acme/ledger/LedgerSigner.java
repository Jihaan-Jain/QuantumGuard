package com.acme.ledger;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;

/** Signs ledger entries with this service's own key pair. */
public final class LedgerSigner {
    private final KeyPair keyPair;

    public LedgerSigner() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        this.keyPair = generator.generateKeyPair();
    }

    public byte[] sign(byte[] entry) throws GeneralSecurityException {
        Signature signer = Signature.getInstance(LedgerAlgorithms.SIGNATURE);
        signer.initSign(keyPair.getPrivate());
        signer.update(entry);
        return signer.sign();
    }

    public boolean verify(byte[] entry, byte[] signature) throws GeneralSecurityException {
        Signature verifier = Signature.getInstance(LedgerAlgorithms.SIGNATURE);
        verifier.initVerify(keyPair.getPublic());
        verifier.update(entry);
        return verifier.verify(signature);
    }

    public PublicKey publicKey() {
        return keyPair.getPublic();
    }
}
