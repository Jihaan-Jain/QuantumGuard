package com.acme.ledger;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class LedgerSignerTest {
    private static final byte[] ENTRY = "2026-12-01;acct-42;+100.00".getBytes(StandardCharsets.UTF_8);

    @Test
    void signatureVerifies() throws Exception {
        LedgerSigner signer = new LedgerSigner();
        assertTrue(signer.verify(ENTRY, signer.sign(ENTRY)));
    }

    @Test
    void tamperedEntryIsRejected() throws Exception {
        LedgerSigner signer = new LedgerSigner();
        byte[] sig = signer.sign(ENTRY);
        byte[] tampered = ENTRY.clone();
        tampered[tampered.length - 1] ^= 1;
        assertFalse(signer.verify(tampered, sig));
    }

    @Test
    void anotherSignersSignatureIsRejected() throws Exception {
        assertFalse(new LedgerSigner().verify(ENTRY, new LedgerSigner().sign(ENTRY)));
    }
}
