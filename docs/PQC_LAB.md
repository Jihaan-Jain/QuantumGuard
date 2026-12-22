# PQC migration lab (Phase 5)

A JWT signing service migrated from RS256 to ML-DSA (FIPS 204), built to find out **what actually breaks**.
Code: `pqc-lab/` (Spring Boot 3.5, JDK 25 LTS). ML-DSA comes from the JDK's own SUN provider (JEP 497,
JDK 24+), with no third-party crypto on the signing path. Every number below comes from a test or a
benchmark in this repo.

## What it does

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/tokens` `{"subject","mode","claims"}` | issuer account (HTTP Basic) | Issue a JWT. `CLASSIC` = RS256, `PQC` = ML-DSA-65, `HYBRID` = one payload signed by both |
| `POST /api/tokens/verify` `{"token"}` | public | Verify under the migration policy and return each signature's result |
| `GET /api/whoami` with `Authorization: Bearer` | token | A relying service: what a real API does with the token |
| `GET /.well-known/jwks.json` | public | RSA, EC, OKP and **AKP** (ML-DSA) public keys |

- **Hybrid** uses the JWS JSON General Serialization (RFC 7515 §7.2.1): one payload with two independent
  signatures, each under its own protected header. It is standard JWS, so no custom format was needed.
- **ML-DSA in JOSE** follows `draft-ietf-cose-dilithium`: alg names `ML-DSA-44/65/87` and key type `AKP`
  with the raw FIPS 204 public key in `pub`. That is still a **draft**, so names may change before it
  becomes an RFC.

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

What it still misses: `Signature.getInstance(keyAlgorithm)`, where the value comes from enum constants, is
reported `UNRESOLVED`. That is the dispatcher pattern Phase 3 found in 38% of real unresolved sites.
Resolving it needs a set of possible values per call site, which is planned engine work.

## Limitations

- Keys are generated in memory at startup and lost on restart. A real issuer keeps them in a KMS or HSM, and
  HSM/KMS support for ML-DSA is still limited, which is itself a migration blocker worth checking per vendor.
- JOSE identifiers for ML-DSA are from an IETF draft and may change.
- Benchmarks cover one machine and one provider (see above).
- ML-KEM (key exchange) is out of scope here. The platform detects it, but this lab is about signatures.

## Run it

```bash
cd pqc-lab
./gradlew test                       # 44 tests: interop, attacks, real-Tomcat limits, sizes
./gradlew jmh                        # ~10 min; results in build/results/jmh/results.json
LAB_ISSUER_USER=issuer LAB_ISSUER_PASSWORD='choose-one' ./gradlew bootRun   # http://localhost:8091
curl -u issuer:choose-one -H 'Content-Type: application/json' \
     -d '{"subject":"alice","mode":"PQC"}' localhost:8091/api/tokens
```
Gradle downloads a JDK 25 toolchain automatically if none is installed.
