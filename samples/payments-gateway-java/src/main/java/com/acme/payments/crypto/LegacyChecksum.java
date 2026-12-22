package com.acme.payments.crypto;

import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.logging.Logger;

public class LegacyChecksum {
    private static final Logger LOG = Logger.getLogger(LegacyChecksum.class.getName());

    // MD5 is kept only for the legacy settlement file format
    public String settlementChecksum(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return HexFormat.of().formatHex(md.digest(data));
    }

    public String digestWith(String algorithmName, byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance(algorithmName);
        return HexFormat.of().formatHex(md.digest(data));
    }

    public void onRotation() {
        LOG.info("RSA key rotated for partner channel");
    }
}
