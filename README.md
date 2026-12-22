# QuantumGuard

Cryptographic discovery and post-quantum migration engineering for Java and Python codebases.

QuantumGuard answers the first question of any PQC migration — *where is our quantum-vulnerable
cryptography, and how sure are we?* — with file/line evidence. It then outputs a standard
**CycloneDX 1.6 CBOM** that later phases (risk engine, ML triage, migration lab) build on.

> Status: **Phase 1 (discovery engine) is working and tested.** Later phases are planned and not built yet;
> see [PROJECT_STATUS.md](PROJECT_STATUS.md).

## What the discovery engine does today

| Source | How | Finds |
|---|---|---|
| Java | tree-sitter AST, two passes (repo-wide constants, static imports) | JCA `getInstance` for KeyPairGenerator / Cipher / Signature / KeyAgreement / MessageDigest / Mac / KeyGenerator / SSLContext / KEM, key sizes from `initialize()`, curves from `ECGenParameterSpec`, JDK 24 `NamedParameterSpec.ML_DSA_*`, encrypt/decrypt and sign/verify direction, JJWT / Nimbus / Auth0 JWT algorithms |
| Python | stdlib `ast` + import-alias resolution | pyca/cryptography, PyCryptodome(x), hashlib, hmac, ssl, PyJWT, python-jose, paramiko, PyNaCl, python-ecdsa, python-rsa |
| Config | `.properties` / `.yml` / `.conf` | JWT algorithms, TLS protocol versions, cipher suites (secret-bearing keys are never inspected) |
| Key material | pyca/cryptography parsers | X.509 certificates (key type/size, signature hash, expiry), committed private/public keys (never echoed), keystores (flagged, never opened) |
| Build files | pom.xml, Gradle, requirements, pyproject | Crypto libraries, **correlated with real imports**: "declared but never imported" is flagged |

Every finding carries: algorithm family, key size / curve / parameter set, padding / mode / hash, operation
(KEYGEN, SIGN, VERIFY, ENCRYPT, ...), **usage kind** (active usage vs import vs comment vs config vs dependency),
**code context** (MAIN / TEST / EXAMPLE), **resolution** (literal / constant / API-implied / unresolved), confidence,
enclosing symbol and a source evidence line.

What the engine guarantees:
- An algorithm named in a comment, log message or unused dependency is **never** reported as active usage.
- A dynamic algorithm (`MessageDigest.getInstance(name)`) is reported as `UNRESOLVED` with confidence 0.
  It goes to the review queue and is never guessed. These are the cases the Phase 3 ML model targets.
- Quantum status comes from a deterministic catalog, never from a model.

## Quick start

```bash
cd discovery
uv venv .venv -p 3.12 && uv pip install -p .venv -e '.[dev]'

.venv/bin/qg scan ../samples/payments-gateway-java                 # table
.venv/bin/qg scan ../samples/kyc-service-python --format json      # full findings
.venv/bin/qg scan ../samples/payments-gateway-java --format cbom -o cbom.json
.venv/bin/qg scan . --fail-on-quantum-vulnerable                   # CI gate, exit 3
.venv/bin/qg eval ../samples/kyc-service-python tests/ground_truth/kyc-service-python.json
.venv/bin/pytest -q
```

## Verified results (Phase 1)

| Check | Result |
|---|---|
| Unit + integration + safety tests | 85 passed |
| `payments-gateway-java` vs ground truth (25 expected findings) | precision 1.00, recall 1.00 |
| `kyc-service-python` vs ground truth (25 expected findings) | precision 1.00, recall 1.00 |
| CBOM validated against the official CycloneDX 1.6 JSON schema | valid (both samples, with and without test code) |

**How to read these numbers:** I wrote both the sample repos and their ground truth to exercise specific
rules and traps. A perfect score shows the rules do what they were designed to do. It says nothing about
accuracy on unseen code. Measuring that on real open-source repos, against a CBOMkit/Semgrep baseline,
is Phase 3.

## Layout

```
discovery/            Python discovery engine (CLI `qg`), tests, ground truth
samples/              Fixture repos (fictional companies; the committed key/cert are throwaway test fixtures)
docs/                 ARCHITECTURE, DECISIONS, THREAT_MODEL
.github/workflows/    CI: tests + dogfood CBOM
```

## References

- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), Aug 2024
- CycloneDX 1.6 CBOM specification
- JEP 496 / JEP 497: ML-KEM and ML-DSA in JDK 24

(Other guidance documents get added here only after they've been read and their identifiers checked.)
