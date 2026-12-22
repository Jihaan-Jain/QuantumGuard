# PQC migration lab (Phase 5)

A JWT signing service migrated from RS256 to ML-DSA (FIPS 204), plus ML-KEM (FIPS 203) key transport and hybrid
TLS, built to find out **what actually breaks**.
Code: `pqc-lab/` (Spring Boot 3.5, JDK 25 LTS). ML-DSA comes from the JDK's own SUN provider (JEP 497,
JDK 24+), with no third-party crypto on the signing path. Every number below comes from a test or a
benchmark in this repo.

## What it does

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/tokens` `{"subject","mode","claims"}` | issuer account (HTTP Basic) | Issue a JWT. `CLASSIC` = RS256, `PQC` = ML-DSA-65, `HYBRID` = one payload signed by both |
| `POST /api/tokens/verify` `{"token"}` | public | Verify under the migration policy and return each signature's result |
| `GET /api/whoami` with `Authorization: Bearer` | token | A relying service: what a real API does with the token |
| `GET /.well-known/jwks.json` | public | RSA, EC, OKP and **AKP** (ML-DSA) public keys, including retired keys still in their window |
| `POST /api/keys/rotate` `{"alg"}` | issuer account | New signing key for one algorithm; tokens already issued keep verifying |

- **Hybrid** uses the JWS JSON General Serialization (RFC 7515 §7.2.1): one payload with two independent
  signatures, each under its own protected header. It is standard JWS, so no custom format was needed.
- **ML-DSA in JOSE** follows **RFC 9964** (May 2026): alg names `ML-DSA-44/65/87`, key type `AKP` with the raw
  FIPS 204 public key in `pub` and a REQUIRED `alg`, pure ML-DSA with an empty context string.
  `Rfc9964VectorsTest` checks the lab against the RFC's **own** test vectors (Appendix A.1, extracted mechanically
  from the RFC text):
  - byte-identical signing input and signature
  - we verify the RFC's signatures for all three parameter sets
  - our RFC 7638 thumbprint equals the RFC's `kid`
  - the 32-byte `priv` seed regenerates the RFC public key

  Key import refuses a missing `alg`, a `kty` that doesn't match the `alg`, any private member, and a key of the
  wrong length. Examples: a 1312-byte ML-DSA-44 key labelled ML-DSA-65; Ed25519/P-256 keys that aren't 32 bytes.

## Interoperability (tests in `InteropTest`)

| Check | Result |
|---|---|
| Nimbus JOSE+JWT verifies our RS256 / PS256 / ES256 / EdDSA tokens, using only our published JWKs | pass |
| We verify Nimbus-signed tokens, using only Nimbus's public JWKs | pass |
| Bouncy Castle verifies the JDK's ML-DSA-44/65/87 signatures, with the key rebuilt from our `AKP` JWK alone | pass |
| The JDK verifies Bouncy Castle's ML-DSA-44/65/87 signatures | pass |
| **Nimbus 10.5 verifies an ML-DSA-65 token** | **fails**: `Unsupported JWS algorithm: ML-DSA-65` |
| **Nimbus 10.5 parses an ML-DSA JWK** | **fails**: `Unsupported key type "kty" parameter: AKP` |

Two independent FIPS 204 implementations agree, so the signatures are correct. The ecosystem around
them is not ready yet: any relying service built on that JOSE library cannot accept PQC tokens.

## Sizes (measured on real tokens, `SizeReportTest`)

Same claims for every row (iss, sub, iat, nbf, exp, jti).

| Algorithm | Signature (bytes) | Compact JWT (chars) | Public JWK (chars) |
|---|---|---|---|
| RS256 / PS256 (RSA-2048) | 256 | 591 | 416 |
| ES256 (P-256) | 64 | 335 | 169 |
| EdDSA (Ed25519) | 64 | 335 | 122 |
| ML-DSA-44 | 2,420 | 3,481 | 1,819 |
| ML-DSA-65 | 3,309 | **4,666** | 2,672 |
| ML-DSA-87 | 4,627 | 6,424 | 3,525 |
| Hybrid RS256 + ML-DSA-65 (JWS JSON) | n/a | 5,158 | n/a |

The signature and key sizes match FIPS 204 Table 2 exactly (asserted in `JwsTest`).

## Failure cases (each reproduced by a test)

**1. Tokens no longer fit where they used to.** Real embedded Tomcat with Spring Boot's default 8 KB
request-header limit, sending real HTTP requests. A binary search found how many bytes of claims still fit
(`LabHttpIT`):

| Algorithm | Room left for claims |
|---|---|
| RS256 | 5,588 bytes |
| ES256 / EdDSA | 5,780 bytes |
| ML-DSA-44 | 3,416 bytes |
| ML-DSA-65 | 2,527 bytes |
| ML-DSA-87 | **1,209 bytes** |

A 3,000-byte claim set (plenty of roles or groups) is accepted with RS256 but rejected with **HTTP 400** by
Tomcat under ML-DSA-65 and ML-DSA-87. An ML-DSA-65 token is also larger than the 4,096 bytes per cookie that
RFC 6265 §6.1 asks browsers to support, so cookie-based sessions break even with small claim sets. Proxies
and load balancers have their own header limits, and each one in the path needs checking.

**2. Hybrid tokens are not bearer tokens.** The JSON serialization contains `{ " : ,`, which the RFC 6750
`b64token` grammar for `Authorization: Bearer` does not allow. In practice, hybrid JWS works for
service-to-service messages and document signing. For bearer tokens, the realistic paths are a direct switch
to ML-DSA, or composite signatures (`draft-ietf-lamps-pq-composite-sigs`) once libraries support them.

**3. Hybrid gives no protection until verifiers require the PQC signature.** An attacker deletes the ML-DSA
signature from a hybrid token. A transition-period verifier accepts what's left, because it still accepts
RS256 alone. Only a verifier past its cutoff, or one set to require PQC, rejects it (`VerifierPolicyTest`).
The migration plan therefore needs a **cutoff date** on verifiers, not just new tokens from the issuer.

**4. Classical failure modes still apply.** All rejected by the verifier and tested:
- a header asking for a different algorithm than the key is pinned to (algorithm confusion)
- `alg: none`
- an unknown `kid`
- an unsupported `crit` header
- unprotected JSON headers
- one bad signature in a hybrid token
- expired tokens, wrong issuer, or missing `exp`

**5. The runtime must be JDK 24+.** On the JDK 17 the rest of this platform uses,
`KeyPairGenerator.getInstance("ML-DSA-65")` throws `NoSuchAlgorithmException`. The migration therefore
includes a JDK upgrade for every signer **and** verifier, or a third-party provider such as Bouncy Castle.

## Key management (`KeyRing`, `EncryptedKeyStore`, tests in `KeyRingTest` and `LabHttpIT`)

- **kid = RFC 7638 thumbprint** of the public JWK (RFC 9964 §6 for AKP). Kids are stable across restarts, and
  anyone can recompute and check them.
- **Persistent, encrypted at rest** with `LAB_KEY_DIR` and `LAB_KEY_PASSWORD` (at least 12 characters). Each private key is
  PKCS#8 under AES-256-GCM, with a key derived by PBKDF2-HMAC-SHA256 at 600,000 iterations and a per-store salt.
  The AAD binds `kid|alg`, so a key file can't be moved onto another key. Files are owner-only (`0600`, directory `0700`)
  and written atomically. Startup **fails** on:
  - a wrong password or a flipped ciphertext byte
  - a file whose `kid` is not the thumbprint of its key
  - a private key that does not match its public key (RFC 9964 §7.4)

  All of these are tested. Without `LAB_KEY_DIR` keys stay in memory, and the log warns about it.
- **Rotation**: one active key per algorithm. The old key becomes verify-only, and **its private key is deleted
  from disk at that moment**. It stays in the JWKS and keeps verifying for token TTL + 60 s clock skew, so tokens
  issued before rotation keep working, and then it is removed. This is tested over real HTTP, including a restart
  inside the window.
- JDK 25 encodes an ML-DSA private key as its **32-byte seed** (54-byte PKCS#8), the same compact form RFC 9964
  requires for `priv`. Asserted in the test.

**Still not an HSM.** A decrypted private key lives in process memory while in use. The real fix is signing inside
a KMS or HSM, where the key never leaves. Support for ML-DSA there is uneven, so check it per vendor before planning
a migration:
- AWS KMS offers ML-DSA signing.
- Google Cloud KMS lists ML-DSA, with conflicting reports on whether it is GA.
- Azure Key Vault had no ML-DSA key type at the time of writing.

## ML-KEM: key transport and TLS (tests in `KemTest`, `HybridTlsTest`)

**Envelope encryption.** `HybridKem` is the post-quantum replacement for "wrap an AES key with RSA-OAEP" (the
pattern in `samples/crypto-commons-java`). DHKEM(X25519) and ML-KEM-768 run side by side, and their secrets are
combined X-Wing style:

`SHA3-256(label ‖ ss_mlkem ‖ ss_x25519 ‖ ct_x25519 ‖ pk_x25519)` → AES-256-GCM.

Tested properties:
- An attacker holding **either** component's private key (a quantum computer against X25519, or a future break of
  ML-KEM) still cannot open the envelope.
- A flipped byte in either encapsulation, or a wrong AAD, fails authentication. ML-KEM never reports a decapsulation
  error (implicit rejection), so tampering surfaces as a GCM tag failure.
- The JDK and Bouncy Castle derive identical raw ML-KEM secrets for 512/768/1024, in both directions. BC applies
  its own KDF by default (`withNoKdf()` turns it off), which is the kind of default that breaks interop.

The combiner follows the X-Wing construction but is **not** byte-compatible with the X-Wing draft. It is a lab
construction, not an interoperable format.

| Key transport (per message) | Overhead (bytes) | Sender (µs) | Recipient (µs) |
|---|---|---|---|
| RSA-3072 OAEP wrap of an AES-256 key | 384 + IV + tag | 146 ± 89 | 5,056 ± 1,960 |
| ML-KEM-768 alone | 1,088 | 92 ± 30 | 118 ± 22 |
| Hybrid X25519 + ML-KEM-768 + AES-GCM (whole envelope) | 1,148 | 529 ± 50 | 565 ± 91 |

ML-KEM-768 decapsulation is ~40× faster than RSA-3072 unwrap. The hybrid costs ~0.5 ms each way, mostly in the
X25519 half. Raw JMH output is in `pqc-lab/reports/jmh-kem-results.json`; the setup and caveats are the same as
below. These are wide error bars on a laptop.

**TLS.** JDK 25.0.5.1 offers `X25519MLKEM768` (hybrid ML-KEM key exchange) **first by default** in TLS 1.3. 25.0.4.1
does not have it at all (measured in Phase 6, `docs/AGENT.md`), so this depends on the JDK 25 *update* release. Real
loopback handshakes, with groups pinned on each side, show:

| Server offers | Client offers | Result |
|---|---|---|
| `X25519MLKEM768` only | JDK 25 default | handshake succeeds |
| `X25519MLKEM768` only | `x25519, secp256r1` (an older client) | **handshake fails** |
| JDK 25 default | `x25519` only | succeeds **over classical x25519**, with no error or warning |

The last row is the migration trap. A server that "supports PQC" still serves old clients over classical key
exchange, and that traffic stays harvest-now-decrypt-later exposed. Nothing in the logs says so. Enforcing hybrid
locks old clients out, so the client inventory has to come first.

## Performance (JMH, `pqc-lab/src/jmh`)

Average time per operation in µs, ± 99.9% confidence interval. A new `Signature` object is created per
operation, as the service does. The signing input is a ~460-byte JWS.

| Algorithm | Sign (µs) | Verify (µs) | Keygen (µs) |
|---|---|---|---|
| RS256 (RSA-2048) | 808 ± 36 | 29 ± 3 | 68,334 ± 33,229 |
| PS256 (RSA-2048) | 811 ± 24 | 30 ± 3 | 69,495 ± 41,249 |
| ES256 (P-256) | 145 ± 9 | 494 ± 14 | 120 ± 13 |
| EdDSA (Ed25519) | 524 ± 6 | 526 ± 49 | 256 ± 6 |
| ML-DSA-44 | 343 ± 36 | 88 ± 2 | 90 ± 2 |
| ML-DSA-65 | 568 ± 76 | 144 ± 3 | 165 ± 2 |
| ML-DSA-87 | 693 ± 39 | 234 ± 10 | 235 ± 1 |

What this shows:
- **CPU is not the obstacle.** On this JDK, ML-DSA-65 signs faster than RSA-2048 (568 vs 808 µs).
- ML-DSA-65 verifies about **5× slower than RSA** (144 vs 29 µs), which matters for APIs that verify every
  request. It is still faster than the JDK's ES256 and EdDSA verification.
- ML-DSA signing time varies more than RSA's, because FIPS 204 signing uses rejection sampling and repeats
  a random number of times.
- RSA key generation takes ~70 ms with a wide spread (random prime search). ML-DSA key generation is ~0.2 ms.

Setup: Eclipse Temurin 25.0.5.1 on a 13th Gen Intel Core i5-13500H laptop (16 threads, frequency scaling on,
light background load). JMH 1 fork, 3×1 s warmup, 5×1 s measurement, single thread. Raw results are in
`pqc-lab/reports/jmh-results.json`. **Read these as relative orders on one JDK, not absolute numbers:** a
laptop with mixed performance/efficiency cores and turbo is noisy, and other providers (Bouncy Castle,
OpenSSL via JNI) perform differently. Reproduce with `cd pqc-lab && ./gradlew jmh`.

## The platform sees the migration

Scanning `pqc-lab/` with the Phase 1 engine:
- Every classical algorithm comes out `QUANTUM_VULNERABLE`, including `SHA256withECDSAinP1363Format`.
- `KeyFactory.getInstance("ML-DSA")` and the `post-quantum-algorithm: ML_DSA_65` setting come out `PQC_STANDARD`.

Dogfooding found a real engine bug, now fixed and tested: `ML_DSA_65` / `MLDSA65` spellings, the JDK's own
`NamedParameterSpec` style, lost their parameter set. A CBOM would then omit the security level.

Dogfooding also drove three engine improvements:
- **Enum dispatch**: `Signature.getInstance(keyAlgorithm)` inside an enum now resolves to *every* value the
  field can hold, one finding per value. Inside `switch (this) { case A, B -> ... }` only the listed constants count.
  It stays `UNRESOLVED` when any constant's value is unknown, when a parameter or local shadows the field, or
  when the code is in a nested class. A partial set is never reported as complete. On the 52-repo corpus it resolved
  1 of 417 unresolved Java sites: Keycloak's SAML `SignatureAlgorithm`, which correctly came out as 5× RSA + DSA. The
  remaining dispatcher sites mostly pass the algorithm as a method parameter (294 of 415), which needs
  inter-procedural analysis.
- **DHKEM** (`KEM.getInstance("DHKEM")`) was unknown and is now `QUANTUM_VULNERABLE`.
- **TLS named groups** (`setNamedGroups(...)`, `jdk.tls.namedGroups` in code or config) are inventoried per group:
  - hybrid ML-KEM groups → `PQC_STANDARD`
  - `X25519Kyber768Draft00` → `PQC_PRESTANDARD`
  - `ffdhe*` / `x25519` / `secp*` → `QUANTUM_VULNERABLE`

  A group list with no post-quantum group is flagged as harvest-now-decrypt-later exposed.

## Limitations

- Keys are encrypted at rest but decrypted into process memory to sign. Signing in a KMS/HSM is not
  implemented: it needs a cloud account or hardware. The `KeyRing` API is the seam where it would go.
- The hybrid KEM combiner is a lab construction (X-Wing style, not the X-Wing wire format).
- Which TLS group a handshake used is inferred by pinning groups, because the JDK's public API does not expose it.
- Benchmarks cover one machine and one provider (see above).

## Run it

```bash
cd pqc-lab
./gradlew test                       # 73 tests: RFC vectors, interop, attacks, key store, KEM, TLS, real-Tomcat limits
./gradlew jmh                        # ~10 min; results in build/results/jmh/results.json
./gradlew jmh -PjmhInclude=KemBenchmark   # one class only
LAB_ISSUER_USER=issuer LAB_ISSUER_PASSWORD='choose-one' \
LAB_KEY_DIR=./keys LAB_KEY_PASSWORD='a long store password' ./gradlew bootRun   # http://localhost:8091
curl -u issuer:choose-one -H 'Content-Type: application/json' \
     -d '{"subject":"alice","mode":"PQC"}' localhost:8091/api/tokens
```
Gradle downloads a JDK 25 toolchain automatically if none is installed.
