package dev.quantumguard.pqclab.jose;

import dev.quantumguard.pqclab.LabProperties;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Signing keys: exactly one ACTIVE key per algorithm, plus RETIRED keys that only verify.
 *
 * <ul>
 *   <li>kid = RFC 7638 thumbprint of the public JWK (RFC 9964 §6 for AKP), so kids are stable and checkable.</li>
 *   <li>{@link #rotate} makes a new active key; the old one keeps verifying for token TTL + clock skew, so tokens
 *       already issued stay valid, then it is dropped from verification and from the JWKS.</li>
 *   <li>With {@code lab.keys.store-dir} set, keys survive restarts in an {@link EncryptedKeyStore}; without it they
 *       live in memory only, which the log says loudly.</li>
 * </ul>
 */
@Component
public class KeyRing {
    private static final Logger log = LoggerFactory.getLogger(KeyRing.class);
    public static final Duration CLOCK_SKEW = Duration.ofSeconds(60);

    public record Entry(SigningKey key, Instant created, Instant retired) {
        public boolean active() {
            return retired == null;
        }
    }

    private final Clock clock;
    private final Duration verifyWindow;
    private final EncryptedKeyStore store;     // null = in memory
    private final Map<String, Entry> byKid = new LinkedHashMap<>();

    public KeyRing(LabProperties props, Clock clock) {
        this.clock = clock;
        this.verifyWindow = props.tokenTtl().plus(CLOCK_SKEW);
        LabProperties.Keys cfg = props.keys();
        if (cfg != null && cfg.storeDir() != null && !cfg.storeDir().isBlank()) {
            String pw = cfg.storePassword();
            store = new EncryptedKeyStore(Path.of(cfg.storeDir()), pw == null ? null : pw.toCharArray());
            for (EncryptedKeyStore.Stored s : store.loadAll()) {
                if (s.retired() == null && !s.canSign()) {
                    throw new IllegalStateException(s.key().kid() + " is marked active but has no private key");
                }
                byKid.put(s.key().kid(), new Entry(s.key(), s.created(), s.retired()));
            }
            log.info("key store {}: loaded {} keys", cfg.storeDir(), byKid.size());
        } else {
            store = null;
            log.warn("lab.keys.store-dir not set: signing keys are in memory only and are lost on restart");
        }
        for (JwsAlgorithm alg : JwsAlgorithm.values()) {
            long active = byKid.values().stream().filter(e -> e.active() && e.key().alg() == alg).count();
            if (active > 1) {
                throw new IllegalStateException("more than one active " + alg.joseName() + " key in the store");
            }
            if (active == 0) {
                add(alg);
            }
        }
        purgeExpired();
    }

    public synchronized SigningKey forAlgorithm(JwsAlgorithm alg) {
        return byKid.values().stream().filter(e -> e.active() && e.key().alg() == alg).findFirst()
                .orElseThrow().key();
    }

    /** Active keys and retired keys still inside their verification window. */
    public synchronized Optional<SigningKey.VerificationKey> verificationKey(String kid) {
        Entry e = byKid.get(kid);
        if (e == null || (!e.active() && !withinWindow(e))) {
            return Optional.empty();
        }
        return Optional.of(e.key().verificationKey());
    }

    public synchronized List<Map<String, Object>> jwks() {
        purgeExpired();
        return byKid.values().stream()
                .sorted(Comparator.comparing((Entry e) -> e.key().alg()).thenComparing(Entry::created))
                .map(e -> {
                    Map<String, Object> jwk = new LinkedHashMap<>(Jwk.toJwk(e.key().verificationKey()));
                    jwk.put("kid", e.key().kid());
                    jwk.put("use", "sig");
                    return jwk;
                }).toList();
    }

    /** New active key for {@code alg}; the previous one becomes verify-only and its private key is discarded. */
    public synchronized Entry rotate(JwsAlgorithm alg) {
        Instant now = clock.instant();
        for (Entry e : new ArrayList<>(byKid.values())) {
            if (e.active() && e.key().alg() == alg) {
                SigningKey verifyOnly = new SigningKey(e.key().kid(), alg,
                        new java.security.KeyPair(e.key().publicKey(), null));
                Entry retired = new Entry(verifyOnly, e.created(), now);
                byKid.put(e.key().kid(), retired);
                if (store != null) {
                    store.save(verifyOnly, e.created(), now);      // rewrites the file without the private key
                }
            }
        }
        Entry fresh = add(alg);
        log.info("rotated {}: new kid {}", alg.joseName(), fresh.key().kid());
        purgeExpired();
        return fresh;
    }

    public synchronized List<Entry> entries() {
        return List.copyOf(byKid.values());
    }

    public List<JwsAlgorithm> algorithms() {
        return List.of(JwsAlgorithm.values());
    }

    private Entry add(JwsAlgorithm alg) {
        var pair = alg.generateKeyPair();
        String kid = Jwk.thumbprint(Jwk.toJwk(new SigningKey.VerificationKey("", alg, pair.getPublic())));
        SigningKey key = new SigningKey(kid, alg, pair);
        Entry e = new Entry(key, clock.instant(), null);
        byKid.put(kid, e);
        if (store != null) {
            store.save(key, e.created(), null);
        }
        return e;
    }

    private boolean withinWindow(Entry e) {
        return clock.instant().isBefore(e.retired().plus(verifyWindow));
    }

    private void purgeExpired() {
        for (Entry e : new ArrayList<>(byKid.values())) {
            if (!e.active() && !withinWindow(e)) {
                byKid.remove(e.key().kid());
                if (store != null) {
                    store.delete(e.key().kid());
                }
            }
        }
    }
}
