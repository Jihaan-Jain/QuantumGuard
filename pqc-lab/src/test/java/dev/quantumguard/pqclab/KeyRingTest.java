package dev.quantumguard.pqclab;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.quantumguard.pqclab.jose.B64;
import dev.quantumguard.pqclab.jose.Jwk;
import dev.quantumguard.pqclab.jose.Jws;
import dev.quantumguard.pqclab.jose.JwsAlgorithm;
import dev.quantumguard.pqclab.jose.KeyRing;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class KeyRingTest {
    static final String PW = "correct horse battery staple";
    static final byte[] PAYLOAD = "{\"sub\":\"alice\"}".getBytes(StandardCharsets.UTF_8);

    /** A clock the test moves forward by hand. */
    static final class TestClock extends Clock {
        Instant now = Instant.parse("2026-12-01T10:00:00Z");

        @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId z) { return this; }
        @Override public Instant instant() { return now; }
    }

    static LabProperties props(Path dir, String pw) {
        return new LabProperties("https://lab", Duration.ofMinutes(15), JwsAlgorithm.RS256, JwsAlgorithm.ML_DSA_65,
                null, false, new LabProperties.Credentials("u", "p"),
                new LabProperties.Keys(dir == null ? null : dir.toString(), pw));
    }

    static boolean verifies(KeyRing ring, String token) {
        Jws.Part part = Jws.parse(token).parts().getFirst();
        return ring.verificationKey((String) part.header().get("kid")).map(k -> Jws.verify(k, part)).orElse(false);
    }

    @Test
    void keysSurviveARestartAndTokensIssuedBeforeItStillVerify(@TempDir Path dir) {
        KeyRing first = new KeyRing(props(dir, PW), new TestClock());
        String token = Jws.signCompact(first.forAlgorithm(JwsAlgorithm.ML_DSA_65), PAYLOAD);

        KeyRing restarted = new KeyRing(props(dir, PW), new TestClock());
        assertThat(restarted.forAlgorithm(JwsAlgorithm.ML_DSA_65).kid()).isEqualTo(first.forAlgorithm(JwsAlgorithm.ML_DSA_65).kid());
        assertThat(verifies(restarted, token)).isTrue();
        assertThat(restarted.jwks()).isEqualTo(first.jwks());
    }

    @Test
    void kidIsTheRfc7638ThumbprintOfThePublishedKey() {
        KeyRing ring = new KeyRing(props(null, null), new TestClock());
        for (var jwk : ring.jwks()) {
            assertThat(jwk.get("kid")).isEqualTo(Jwk.thumbprint(jwk));
        }
    }

    @Test
    void privateKeysAreEncryptedAtRestAndOwnerOnly(@TempDir Path dir) throws Exception {
        KeyRing ring = new KeyRing(props(dir, PW), new TestClock());
        var key = ring.forAlgorithm(JwsAlgorithm.ML_DSA_65);
        Path file = dir.resolve(key.kid() + ".json");
        String stored = Files.readString(file);
        byte[] pkcs8 = key.keyPair().getPrivate().getEncoded();
        // JDK 25 encodes an ML-DSA private key as the 32-byte seed (54-byte PKCS#8), the form RFC 9964 §4 uses for "priv"
        assertThat(pkcs8).hasSize(54);
        // no 24-byte window of the PKCS#8 encoding appears in the file, base64url or base64
        for (int i = 0; i + 24 <= pkcs8.length; i += 24) {
            byte[] w = java.util.Arrays.copyOfRange(pkcs8, i, i + 24);
            assertThat(stored).doesNotContain(B64.enc(w)).doesNotContain(java.util.Base64.getEncoder().encodeToString(w));
        }
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(file))).isEqualTo("rw-------");
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(dir))).isEqualTo("rwx------");
    }

    @Test
    void wrongPasswordTamperingAndSwappedFilesFailLoudly(@TempDir Path dir) throws Exception {
        KeyRing ring = new KeyRing(props(dir, PW), new TestClock());
        assertThatThrownBy(() -> new KeyRing(props(dir, "not the right password"), new TestClock()))
                .hasMessageContaining("wrong password or tampered");

        String kid = ring.forAlgorithm(JwsAlgorithm.ML_DSA_65).kid();
        Path file = dir.resolve(kid + ".json");
        String original = Files.readString(file);
        // swap in the RSA key's public JWK: the kid no longer matches the stored key
        String rsaJwk = Files.readString(dir.resolve(ring.forAlgorithm(JwsAlgorithm.RS256).kid() + ".json"));
        Files.writeString(file, original.replaceFirst("(?s)\"jwk\" : \\{.*?\\}", java.util.regex.Matcher.quoteReplacement(
                rsaJwk.replaceFirst("(?s).*?(\"jwk\" : \\{.*?\\}).*", "$1"))));
        assertThatThrownBy(() -> new KeyRing(props(dir, PW), new TestClock())).hasMessageContaining("thumbprint");

        // flip one character of the ciphertext: GCM authentication fails
        String ct = original.replaceFirst("(?s).*\"ct\" : \"([^\"]+)\".*", "$1");
        char c = ct.charAt(10);
        Files.writeString(file, original.replace(ct, ct.substring(0, 10) + (c == 'A' ? 'B' : 'A') + ct.substring(11)));
        assertThatThrownBy(() -> new KeyRing(props(dir, PW), new TestClock())).hasMessageContaining("tampered");
    }

    @Test
    void shortPasswordIsRefused(@TempDir Path dir) {
        assertThatThrownBy(() -> new KeyRing(props(dir, "short"), new TestClock())).hasMessageContaining("12 characters");
        assertThatThrownBy(() -> new KeyRing(props(dir, null), new TestClock())).hasMessageContaining("12 characters");
    }

    @Test
    void rotationKeepsOldTokensValidForTheirLifetimeThenDropsTheKey(@TempDir Path dir) throws Exception {
        TestClock clock = new TestClock();
        KeyRing ring = new KeyRing(props(dir, PW), clock);
        var old = ring.forAlgorithm(JwsAlgorithm.ML_DSA_65);
        String oldToken = Jws.signCompact(old, PAYLOAD);

        var fresh = ring.rotate(JwsAlgorithm.ML_DSA_65).key();
        assertThat(fresh.kid()).isNotEqualTo(old.kid());
        assertThat(ring.forAlgorithm(JwsAlgorithm.ML_DSA_65).kid()).isEqualTo(fresh.kid());
        assertThat(verifies(ring, oldToken)).isTrue();                                     // still inside TTL
        assertThat(ring.jwks()).extracting(k -> k.get("kid")).contains(old.kid(), fresh.kid());
        String retiredFile = Files.readString(dir.resolve(old.kid() + ".json"));
        assertThat(retiredFile).doesNotContain("\"ct\"").contains("\"retired\" : \"2026-12-01T10:00:00Z\"");  // private key gone

        // restart inside the window: the retired key is still there, verify-only
        KeyRing restarted = new KeyRing(props(dir, PW), clock);
        assertThat(verifies(restarted, oldToken)).isTrue();
        assertThat(restarted.forAlgorithm(JwsAlgorithm.ML_DSA_65).kid()).isEqualTo(fresh.kid());

        clock.now = clock.now.plus(Duration.ofMinutes(15)).plus(KeyRing.CLOCK_SKEW).plusSeconds(1);
        assertThat(verifies(ring, oldToken)).isFalse();                                    // TTL + skew passed
        assertThat(ring.jwks()).extracting(k -> k.get("kid")).doesNotContain(old.kid());
        assertThat(dir.resolve(old.kid() + ".json")).doesNotExist();
        assertThat(verifies(ring, Jws.signCompact(ring.forAlgorithm(JwsAlgorithm.ML_DSA_65), PAYLOAD))).isTrue();
    }

    @Test
    void inMemoryModeStillWorksWithoutAStore() {
        KeyRing ring = new KeyRing(props(null, null), new TestClock());
        assertThat(verifies(ring, Jws.signCompact(ring.forAlgorithm(JwsAlgorithm.RS256), PAYLOAD))).isTrue();
    }
}
