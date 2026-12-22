package com.acme.ledger;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import org.junit.jupiter.api.Test;

class PartnerChannelTest {
    @Test
    void offersX25519() {
        assertTrue(Arrays.asList(PartnerChannel.parameters().getNamedGroups()).contains("x25519"));
    }
}
