package com.acme.ledger;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/** Content checksum stored next to every archived ledger entry. */
public final class EntryChecksum {
    private EntryChecksum() {
    }

    public static String of(String entry) {
        try {
            MessageDigest digest = MessageDigest.getInstance(LedgerAlgorithms.CHECKSUM);
            return HexFormat.of().formatHex(digest.digest(entry.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
