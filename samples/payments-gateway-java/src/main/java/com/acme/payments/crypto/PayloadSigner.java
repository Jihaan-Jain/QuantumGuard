package com.acme.payments.crypto;

import static com.acme.payments.crypto.CryptoConstants.SIGNATURE_ALG;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;

public class PayloadSigner {
    private final PrivateKey privateKey;
    private final PublicKey partnerKey;

    public PayloadSigner(PrivateKey privateKey, PublicKey partnerKey) {
        this.privateKey = privateKey;
        this.partnerKey = partnerKey;
    }

    public byte[] sign(byte[] payload) throws GeneralSecurityException {
        Signature signer = Signature.getInstance(SIGNATURE_ALG);
        signer.initSign(privateKey);
        signer.update(payload);
        return signer.sign();
    }

    public boolean verifyPartner(byte[] payload, byte[] sig) throws GeneralSecurityException {
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(partnerKey);
        verifier.update(payload);
        return verifier.verify(sig);
    }
}
