# QuantumGuard

Cryptographic discovery and post-quantum migration engineering for Java and Python codebases.

QuantumGuard answers the first question of any PQC migration — *where is our quantum-vulnerable
cryptography, and how sure are we?* — with file/line evidence. It then outputs a standard
**CycloneDX 1.6 CBOM** that later phases (risk engine, ML triage, migration lab) build on.

> Status: **Phase 1 (discovery engine) and Phase 2 (enterprise API) are working and tested.** Later phases are
> planned and not built yet; see [PROJECT_STATUS.md](PROJECT_STATUS.md).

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

## Enterprise API (Phase 2)

Spring Boot 3.5 + PostgreSQL (Flyway). Register repositories with their business context, run scans
asynchronously (the API runs the engine as a sandboxed subprocess) or ingest reports uploaded by CI. Then query and
filter findings, triage them, diff scans, download the CBOM, and read the audit trail. Roles:
VIEWER < ANALYST < ADMIN, plus an upload-only CI role. Triage decisions follow a finding's fingerprint across
scans. Endpoints and a curl walkthrough are in [docs/API.md](docs/API.md).

```bash
cp .env.example .env && docker compose up -d --build     # http://localhost:8090
cd api && ./gradlew test                                  # needs Docker (Testcontainers) + discovery/.venv
```

## Verified results

| Check | Result |
|---|---|
| Discovery engine tests (unit, integration, safety) | 124 passed |
| API tests: unit + integration on real PostgreSQL (Testcontainers) driving the real engine | 36 passed |
| Agent tests: audit chain, workspace isolation, recipes, isolation of failing recipes, HTTP service, real sandbox | 37 passed |
| PQC lab tests (JDK 25): RFC 9964 vectors, interop, migration attacks, key store/rotation, ML-KEM, hybrid TLS, real-Tomcat limits | 73 passed |
| Docker Compose stack: scan via API, filters, diff, path allow-list, JSON logs | verified manually |
| `payments-gateway-java` vs ground truth (25 expected findings) | precision 1.00, recall 1.00 |
| `kyc-service-python` vs ground truth (25 expected findings) | precision 1.00, recall 1.00 |
| `crypto-commons-java` (shared library sample) vs ground truth (5 expected findings) | precision 1.00, recall 1.00 |
| `ledger-service-java` (buildable sample for the agent) vs ground truth (12 expected findings) | precision 1.00, recall 1.00 |
| CBOM validated against the official CycloneDX 1.6 JSON schema | valid (both samples, with and without test code) |

**How to read these numbers:** I wrote both the sample repos and their ground truth to exercise specific
rules and traps. A perfect score shows the rules do what they were designed to do. It says nothing about
accuracy on unseen code. Running the engine over 52 real open-source repos (Phase 3) found and fixed real
bugs. A head-to-head comparison against CBOMkit/Semgrep is still open.

## Engineering agent (Phase 6)

The agent turns findings into a tested patch and stops at a human. On `samples/ledger-service-java`:
1. It plans: 3 changes it can make itself, and RSA key wrapping, JWT and test code left for humans, each with the reason.
2. It runs the repository's tests in an offline sandbox (no network, read-only root, no capabilities): 7 pass.
3. It applies the changes. A test fails: archived checksums depend on SHA-1.
4. It tests each change alone, finds the culprit, drops it and keeps ML-DSA-65 signing plus hybrid TLS: 7 tests pass.
5. It rescans: vulnerable findings 9 → 6, nothing new.
6. It waits. The requester cannot approve their own patch (enforced in the agent, the API and the database).

Every step lands in a hash-chained audit log with its evidence. It is deterministic: no model decides anything, so
repository text has nothing to inject into. Full write-up: [docs/AGENT.md](docs/AGENT.md).

## PQC migration lab (Phase 5)

An RS256 JWT service migrated to ML-DSA (FIPS 204, built into JDK 24+), built to find out what breaks. All
numbers are measured:

| | RS256 | ML-DSA-65 |
|---|---|---|
| Compact JWT | 591 chars | 4,666 chars |
| Room for claims under Tomcat's 8 KB default header limit | 5,588 bytes | 2,527 bytes |
| Sign / verify (JMH, one laptop) | 808 / 29 µs | 568 / 144 µs |
| Verifiable by Nimbus JOSE 10.5 | yes | no (`Unsupported JWS algorithm`) |

The JDK and Bouncy Castle verify each other's ML-DSA signatures, and the lab verifies RFC 9964's own test vectors,
so the cryptography is ready. ML-KEM-768 key transport is ~40× faster to decrypt than RSA-3072 OAEP, and JDK 25 offers
hybrid `X25519MLKEM768` TLS by default, but it silently falls back to classical key exchange for old clients. Sizes, library
support, cookie and header limits, and verifier policy are what break. Hybrid tokens add protection only once
verifiers *require* the PQC signature. Full write-up: [docs/PQC_LAB.md](docs/PQC_LAB.md).

## Dependency graph and risk (Phase 4)

"Which crypto do we fix first?" Each finding gets a score made of named factors, each with a reason:
- the algorithm
- Mosca's inequality for harvest-now-decrypt-later (confidentiality only, against the 2035 deadline from the
  NIST IR 8547 draft)
- data sensitivity, business criticality and internet exposure
- blast radius: how many repos depend on this one, from a graph built out of what each repo publishes and declares

A shared library inherits the most demanding context of the services that use it, so this is what the API returns:

```
88 CRITICAL  RSA  crypto-commons/EnvelopeEncryption.java:33
   +35  breakable by a cryptographically relevant quantum computer (Shor)
   +20  data kept 10y (inherited from payments-gateway) + migration 3y = 13y > 9y left before 2035
   +12  RESTRICTED data (inherited from payments-gateway)
    +9  CRITICAL business criticality (inherited from payments-gateway)
    +8  reachable from the internet (inherited from payments-gateway)
    +4  shared code: 1 other repository depends on it
```

Rules, weights and limitations: [docs/RISK_MODEL.md](docs/RISK_MODEL.md). Endpoints: [docs/API.md](docs/API.md).

## ML triage (Phase 3)

Rules can't resolve a call like `Cipher.getInstance(alg)` when `alg` arrives from a caller or from config.
The ML step suggests the likely algorithm group for those sites. It is **advisory only**: it adds an
`ml_suggestion` and never changes quantum status, resolution or confidence (D-003, D-013).

- Labels come from real code: call sites in 52 pinned open-source repos where the rules *did* resolve the
  algorithm. The algorithm text is masked out of the features, so the model must infer it from the surrounding
  code, the way it has to on unresolved sites.
- Evaluation is grouped by repository, so the model never sees test-repo code while training.

| | Accuracy | Macro-F1 |
|---|---|---|
| Baseline: most common group for the API | 73.1% | 0.425 |
| TF-IDF + logistic regression, API-constrained | **82.2%** | **0.668** |
| Same model at confidence ≥ 0.8 (43% coverage) | 96.4% | |
| Real unresolved sites, traced by hand (25 single-answer sites) | 76% | |

The last row matters most. Unresolved code is harder than the labelled data, and 15 of 40 sampled sites have
no single answer at all. Full report with per-class results, ablations and errors: `ml/reports/EVALUATION.md`.

```bash
cd ml && uv venv && uv pip install -e ../discovery -e '.[dev]'
.venv/bin/qg-ml fetch && .venv/bin/qg-ml build && .venv/bin/qg-ml train   # ~2.6 GB clones, ~3 min build, ~1 min train
qg scan REPO --format json -o r.json && .venv/bin/qg-ml suggest r.json --repo REPO
```

## Layout

```
discovery/            Python discovery engine (CLI `qg`), tests, ground truth
api/                  Spring Boot API (Java 17), Flyway migrations, Testcontainers tests
ml/                   ML triage (CLI `qg-ml`): pinned corpus manifest, dataset, training, reports/
pqc-lab/              RS256→ML-DSA JWT service (JDK 25), interop/attack/limit tests, JMH benchmarks
agent/                Engineering agent (CLI `qg-agent`, FastAPI service), sandbox images in agent/sandbox/
samples/              Fixture repos (fictional companies; payments depends on crypto-commons; the committed key/cert are throwaway test fixtures)
docs/                 AGENT, ARCHITECTURE, API, DECISIONS, PQC_LAB, RISK_MODEL, THREAT_MODEL
.github/workflows/    CI: engine tests + ground truth, API tests, image build
Dockerfile, docker-compose.yml   API + engine image, Postgres; secrets from .env
```

## References

- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), Aug 2024
- CycloneDX 1.6 CBOM specification
- JEP 496 / JEP 497: ML-KEM and ML-DSA in JDK 24

(Other guidance documents get added here only after they've been read and their identifiers checked.)
