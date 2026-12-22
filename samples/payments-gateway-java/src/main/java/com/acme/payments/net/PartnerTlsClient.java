package com.acme.payments.net;

import javax.crypto.KeyAgreement;
import javax.net.ssl.SSLContext;

public class PartnerTlsClient {
    public SSLContext context() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLSv1.2");
        ctx.init(null, null, null);
        return ctx;
    }

    public KeyAgreement ephemeralAgreement() throws Exception {
        return KeyAgreement.getInstance("ECDH");
    }
}
