package com.acme.ledger;

import javax.net.ssl.SSLParameters;

/** TLS settings for the connection to the clearing partner. */
public final class PartnerChannel {
    private PartnerChannel() {
    }

    public static SSLParameters parameters() {
        SSLParameters params = new SSLParameters();
        params.setProtocols(new String[] {"TLSv1.3"});
        params.setNamedGroups(new String[] {"x25519", "secp256r1"});
        return params;
    }
}
