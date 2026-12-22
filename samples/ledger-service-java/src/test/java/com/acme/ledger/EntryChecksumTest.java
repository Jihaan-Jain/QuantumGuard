package com.acme.ledger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import org.junit.jupiter.api.Test;

class EntryChecksumTest {
    @Test
    void sameEntrySameChecksum() {
        assertEquals(EntryChecksum.of("a"), EntryChecksum.of("a"));
        assertNotEquals(EntryChecksum.of("a"), EntryChecksum.of("b"));
    }

    /** Checksums are stored with archived entries: the genesis entry's value is in every archive since 2019. */
    @Test
    void matchesTheArchivedGenesisChecksum() {
        assertEquals("fe10566e2adeece8faf585a8fbd5db896e4a60f7", EntryChecksum.of("genesis"));
    }
}
