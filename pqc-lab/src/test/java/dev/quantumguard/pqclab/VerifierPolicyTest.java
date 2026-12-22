package dev.quantumguard.pqclab;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.quantumguard.pqclab.jose.B64;
import dev.quantumguard.pqclab.jose.Jws;
import dev.quantumguard.pqclab.jose.JwsAlgorithm;
import dev.quantumguard.pqclab.jose.SigningKey;
import dev.quantumguard.pqclab.verify.TokenVerifier;
import dev.quantumguard.pqclab.verify.VerificationPolicy;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** Attacks and mistakes during an RSA -> ML-DSA migration, and the verifier rules that stop them. */
class VerifierPolicyTest {
    static final Instant NOW = Instant.parse("2027-01-01T00:00:00Z");
    static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    static final SigningKey RSA = new SigningKey("rsa-1", JwsAlgorithm.RS256, JwsAlgorithm.RS256.generateKeyPair());
    static final SigningKey ML = new SigningKey("mldsa-1", JwsAlgorithm.ML_DSA_65, JwsAlgorithm.ML_DSA_65.generateKeyPair());
    static final Map<String, SigningKey> KEYS = Map.of(RSA.kid(), RSA, ML.kid(), ML);

    static byte[] claims(long exp) {
        return ("{\"iss\":\"lab\",\"sub\":\"alice\",\"exp\":" + exp + "}").getBytes(StandardCharsets.UTF_8);
    }

    static final byte[] VALID = claims(NOW.plusSeconds(600).getEpochSecond());

    static TokenVerifier verifier(Instant cutoff, boolean requirePq) {
        return new TokenVerifier(kid -> Optional.ofNullable(KEYS.get(kid)).map(SigningKey::verificationKey),
                new VerificationPolicy(EnumSet.allOf(JwsAlgorithm.class), cutoff, requirePq, "lab", Duration.ofSeconds(30)),
                CLOCK);
    }

    static final TokenVerifier TRANSITION = verifier(null, false);                       // accept both
    static final TokenVerifier AFTER_CUTOFF = verifier(NOW.minus(Duration.ofDays(1)), false);

    @Test
    void duringTransitionBothClassicalAndPqcTokensAreAccepted() {
        assertThat(TRANSITION.verify(Jws.signCompact(RSA, VALID)).valid()).isTrue();
        assertThat(TRANSITION.verify(Jws.signCompact(ML, VALID)).valid()).isTrue();
        var hybrid = TRANSITION.verify(Jws.signGeneral(List.of(RSA, ML), VALID));
        assertThat(hybrid.valid()).isTrue();
        assertThat(hybrid.signatures()).extracting(TokenVerifier.SignatureCheck::alg).containsExactly("RS256", "ML-DSA-65");
    }

    @Test
    void afterTheCutoffClassicalOnlyTokensAreRejected() {
        var r = AFTER_CUTOFF.verify(Jws.signCompact(RSA, VALID));
        assertThat(r.valid()).isFalse();
        assertThat(r.reason()).startsWith("classical-only tokens are not accepted after");
        assertThat(AFTER_CUTOFF.verify(Jws.signCompact(ML, VALID)).valid()).isTrue();
    }

    /** The core hybrid lesson: an attacker deletes the ML-DSA signature and keeps the (forgeable) RSA one. */
    @Test
    void strippingThePqSignatureFromAHybridTokenIsCaughtOnlyOncePqIsRequired() throws Exception {
        String hybrid = Jws.signGeneral(List.of(RSA, ML), VALID);
        var m = new ObjectMapper().readValue(hybrid, Map.class);
        @SuppressWarnings("unchecked")
        var sigs = (List<Object>) m.get("signatures");
        m.put("signatures", List.of(sigs.get(0)));    // RS256 only
        String stripped = new ObjectMapper().writeValueAsString(m);

        assertThat(TRANSITION.verify(stripped).valid()).isTrue();       // degrades to classical: no extra protection
        var r = AFTER_CUTOFF.verify(stripped);
        assertThat(r.valid()).isFalse();
        assertThat(verifier(null, true).verify(stripped).valid()).isFalse();
    }

    @Test
    void oneBadSignatureFailsTheWholeHybridToken() throws Exception {
        String hybrid = Jws.signGeneral(List.of(RSA, ML), VALID);
        var m = new ObjectMapper().readValue(hybrid, Map.class);
        @SuppressWarnings("unchecked")
        var sigs = (List<Map<String, Object>>) m.get("signatures");
        byte[] sig = B64.dec((String) sigs.get(1).get("signature"));
        sig[10] ^= 1;
        sigs.get(1).put("signature", B64.enc(sig));
        var r = TRANSITION.verify(new ObjectMapper().writeValueAsString(m));
        assertThat(r.valid()).isFalse();
        assertThat(r.reason()).isEqualTo("signature invalid: mldsa-1");
    }

    @Test
    void headerCannotChooseADifferentAlgorithmForAKey() {
        // header says RS256 but names the ML-DSA key: classic algorithm confusion
        String header = B64.enc("{\"alg\":\"RS256\",\"kid\":\"mldsa-1\"}".getBytes());
        String token = header + "." + B64.enc(VALID) + "." + B64.enc(new byte[256]);
        var r = TRANSITION.verify(token);
        assertThat(r.valid()).isFalse();
        assertThat(r.reason()).contains("pinned to ML-DSA-65");
    }

    @Test
    void noneUnknownKidCritAndUnprotectedHeadersAreRejected() {
        String body = B64.enc(VALID);
        assertThat(TRANSITION.verify(B64.enc("{\"alg\":\"none\",\"kid\":\"rsa-1\"}".getBytes()) + "." + body + ".")
                .reason()).isEqualTo("algorithm not allowed: none");
        assertThat(TRANSITION.verify(B64.enc("{\"alg\":\"RS256\",\"kid\":\"nope\"}".getBytes()) + "." + body + ".AA")
                .reason()).isEqualTo("unknown kid: nope");
        assertThat(TRANSITION.verify(B64.enc("{\"alg\":\"RS256\",\"kid\":\"rsa-1\",\"crit\":[\"x\"]}".getBytes())
                + "." + body + ".AA").reason()).startsWith("unsupported critical header");
        String json = "{\"payload\":\"" + body + "\",\"signatures\":[{\"protected\":\"e30\",\"header\":{\"alg\":\"RS256\"},"
                + "\"signature\":\"AA\"}]}";
        assertThat(TRANSITION.verify(json).reason()).contains("unprotected headers not accepted");
    }

    @Test
    void claimsAreCheckedOnlyAfterSignaturesAndPolicy() {
        var expired = TRANSITION.verify(Jws.signCompact(ML, claims(NOW.minusSeconds(60).getEpochSecond())));
        assertThat(expired.reason()).isEqualTo("token expired");
        var noExp = TRANSITION.verify(Jws.signCompact(ML, "{\"iss\":\"lab\"}".getBytes()));
        assertThat(noExp.reason()).isEqualTo("exp is required");
        var wrongIss = TRANSITION.verify(Jws.signCompact(ML,
                ("{\"iss\":\"evil\",\"exp\":" + NOW.plusSeconds(60).getEpochSecond() + "}").getBytes()));
        assertThat(wrongIss.reason()).isEqualTo("unexpected issuer");
    }
}
