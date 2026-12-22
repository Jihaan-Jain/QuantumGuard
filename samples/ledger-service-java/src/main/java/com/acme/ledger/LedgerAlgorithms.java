package com.acme.ledger;

/** Central algorithm choices for the ledger. */
final class LedgerAlgorithms {
    static final String SIGNATURE = "SHA256withRSA";
    static final String CHECKSUM = "SHA-1";

    private LedgerAlgorithms() {
    }
}
