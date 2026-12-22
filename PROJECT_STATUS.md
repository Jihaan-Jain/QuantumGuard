# Project status

Target: ~30 days. One working vertical slice at a time, tests green before expanding.

| # | Phase | Status |
|---|---|---|
| 1 | Discovery engine: Java/Python/config/keys/deps → findings + CycloneDX CBOM | **Done** (106 tests; 3 samples P=R=1.0; CBOM schema-valid) |
| 2 | Enterprise API (Spring Boot + PostgreSQL): store scans, findings history, auth/RBAC | **Done** (31 tests with Phase 4, on real Postgres; Docker stack verified) |
| 3 | ML triage: algorithm suggestions for unresolved call sites, from a 52-repo pinned corpus, repo-grouped CV | **Done** (see `ml/reports/EVALUATION.md`) |
| 4 | Dependency graph + explainable risk rules (exposure, data sensitivity, retention, dependents) | **Done** (see `docs/RISK_MODEL.md`) |
| 5 | PQC lab: RSA→ML-DSA Spring signing service on JDK 24, JWS/JWT interop, benchmarks, failing cases | **Done** (JDK 25; 44 tests; see `docs/PQC_LAB.md`) |
| 6 | Engineering agent: sandboxed investigation, patch in isolated branch, tests, human approval, audit log | **Done** (37 agent + 5 API tests; see `docs/AGENT.md`) |
| 7 | React dashboard, CI/CD, docs | Planned |

## Phase 3 results (all computed; details in `ml/reports/EVALUATION.md`)

- Data: 1,210 labelled call sites from 39 of 52 pinned open-source repos, plus 527 real unresolved sites.
- Repo-grouped 5-fold CV: **82.2% accuracy, macro-F1 0.668**, against an API-prior baseline of 73.1% / 0.425.
  At confidence ≥ 0.8: 43% coverage, 96.4% accuracy.
- I traced 40 sampled real unresolved sites in the source. 15 have no single answer (dispatchers). On the other
  25 the model is right on 19 (76%), and on 16 of the 19 (84%) it gives at ≥ 0.8. It is weaker than CV, as expected.
- Weak spots: PQC (11 examples, recall 0), legacy symmetric (recall 0.27), and rare classes pulled towards RSA.
- Scanning the corpus exposed and fixed engine bugs: Java memory (2.66 GB → 142 MB peak on Keycloak), cross-file
  constant scope, and 6 algorithms missing from the catalog (42 sites wrongly left "unresolved").

## Phase 6 results (details in `docs/AGENT.md`)

- Deterministic agent: engine findings → evidence-backed plan → anchored recipes → offline sandbox tests → rescan →
  four-eyes approval. Every step is in a hash-chained audit log with content-addressed evidence.
- `ledger-service-java` (new buildable sample): 3 recipes applied. The SHA-1→SHA-256 change broke an archived-checksum
  test, so the agent isolated it, dropped it and kept ML-DSA-65 + hybrid TLS. 7/7 tests pass, vulnerable findings 9 → 6.
- The same flow runs live through Docker Compose and the API, and both audit trails agree.
- Sandbox: no network, read-only root, no capabilities, non-root (asserted). Dependencies are baked in from trusted
  inputs; a repository's build never gets network access.
- Four-eyes in three places (agent, API, database CHECK). A refusal is audited in its own transaction (a test found
  that the refusal's rollback had erased it).
- Measured: Temurin 25.0.4.1 lacks `X25519MLKEM768` while 25.0.5.1 has it, and `jdk.tls.namedGroups` naming only an
  unknown group crashes TLS setup. The recipe and the docs state the exact runtime.
- Engine additions from this phase: `setProtocols` TLS versions, plus the 4th sample with ground truth
  (P=R=1.0, 12 findings).

## Known gaps (Phase 6)

- Four recipes. Key transport, JWT and PKI end as plan items by design (wire formats, other parties).
- The sandbox runs Maven and pytest with a pinned toolchain; Gradle is not supported yet.
- The Docker socket makes the agent host-privileged (opt-in profile, documented). gVisor is supported via
  `QG_SANDBOX_RUNTIME`; rootless Docker is not set up.
- No LLM planner: the agent is deterministic. Adding one would need a provider decision and the same gates.

## Phase 5 results (details in `docs/PQC_LAB.md`)

- RS256 → ML-DSA-65 JWT service with CLASSIC / HYBRID (JWS JSON, RFC 7515 §7.2.1) / PQC modes and AKP JWKS.
- Interop: Nimbus ↔ our JOSE for RS256/PS256/ES256/EdDSA, and Bouncy Castle ↔ JDK ML-DSA in both directions.
  Nimbus 10.5 rejects ML-DSA tokens and AKP keys.
- Measured: an ML-DSA-65 JWT is 4,666 chars against 591 for RS256. Under Tomcat's 8 KB default, room for claims
  drops from 5,588 to 2,527 bytes (1,209 for ML-DSA-87), and a 3 KB claim set gets HTTP 400.
- JMH: ML-DSA-65 signs faster than RSA-2048 (568 vs 808 µs) but verifies ~5× slower (144 vs 29 µs).
- Hybrid lesson, tested: stripping the PQC signature is caught only once verifiers require PQC (cutoff date).
- Dogfooding fixed an engine bug: the `ML_DSA_65` spelling lost its parameter set.

### Phase 5 gaps, closed afterwards

| Gap | What was done | Evidence |
|---|---|---|
| ML-DSA JOSE names "from a draft" | The draft became **RFC 9964** (May 2026). Our encoding already matched it; import now enforces its rules (required `alg`, no `priv`, `kty`↔`alg`, exact key length) and kids are RFC 7638 thumbprints | The RFC's own Appendix A vectors: byte-identical signatures verify, thumbprint = RFC `kid`, seed → RFC public key (10 tests) |
| Keys in memory only | Encrypted on-disk key store (PBKDF2 600k + AES-256-GCM, AAD-bound, 0600, atomic writes) and rotation with a verification window; retired keys lose their private part | Restart, wrong password, tampered and swapped files, mismatched pair, rotation over HTTP (8 tests) |
| Enum-dispatched algorithms unresolved | Engine resolves enum fields to their full value set, narrowed by `switch (this)`; never reports a partial set | 5 soundness tests; corpus: 1 of 417 sites (Keycloak SAML, verified by hand) |
| ML-KEM not in the lab | Hybrid X25519 + ML-KEM-768 envelope, JDK ↔ BC ML-KEM interop, real TLS 1.3 `X25519MLKEM768` handshakes, JMH vs RSA-OAEP | 11 tests; ML-KEM-768 decapsulation ~40× faster than RSA-3072 unwrap; silent classical fallback for old TLS clients shown |

Engine work from the same pass: DHKEM catalogued as quantum-vulnerable, and TLS named groups inventoried per group.

## Known gaps (Phase 5, still open)

- Signing keys are decrypted into process memory. KMS/HSM signing needs a cloud account or hardware, and ML-DSA
  support differs by vendor.
- Benchmarks come from one laptop and one provider. Treat them as relative.
- The engine does not follow algorithm names passed as method parameters (294 of 415 unresolved Java sites).
- The hybrid KEM combiner is X-Wing-style, not the X-Wing wire format.

## Phase 4 results

- The engine now reports each repo's published packages and declared dependencies. Test-scoped dependencies,
  dev extras and test-fixture build files are excluded, and `${...}` coordinates are never guessed.
- Across the 52-repo corpus the graph finds 46 real cross-repo edges (e.g. `cxf → ws-wss4j → santuario xmlsec`).
  Excluding test scope removed 11 spurious ones.
- Risk: explainable factors (algorithm, Mosca/HNDL for confidentiality, sensitivity, criticality, exposure,
  blast radius, long-lived certificates, test code ×0.25). Shared libraries inherit their consumers' context.
- Verified on the Docker stack: the V2 migration applied over existing Phase 2 data, the
  `payments-gateway → crypto-commons` edge was found, and the library ranks 88 CRITICAL with every point explained.
- A rule test caught a real crash (`Set.of(..).contains(null)` on findings without a primitive) before it shipped.

## Known gaps (Phase 4)

- Package identity is self-asserted by build files and reports, so a report can fake an edge (THREAT_MODEL).
- Gradle repos publish no coordinates yet. Only Maven and PyPI are covered (no npm or Go).
- Weights are policy, not calibrated, and ties within a band are common.
- Risk is computed on read. That suits hundreds of repos; materialise it for thousands.

## Known gaps (Phase 3)

- No comparison yet against CBOMkit/Semgrep on the corpus (the README's Phase 1 note promised one). Still open.
- The model is not shipped in the Docker image: `qg.scan.ml-command` is optional and off by default.
- Dispatchers (38% of the traced sample) need interprocedural analysis (callers/config), not a single label.
- 28 corpus files fail to parse, all Python 2 or template files. Reported as engine errors, never crashes.

## Environment notes
- Local JDK is 17. Phase 5 needs JDK 24+ for ML-DSA / ML-KEM (`eclipse-temurin:24` Docker image).
- Semgrep isn't installed. Java analysis uses tree-sitter. Semgrep may come in as an independent baseline for Phase 3.

## Known gaps (Phase 2)
- Users come from config (HTTP Basic). OIDC/SSO is planned with the dashboard (Phase 7).
- Finding fingerprints include the line number, so moving code shows as resolved + introduced. Content-based fingerprints are planned.
- Repositories are local paths. Cloning from Git (with credentials kept in a secret store) isn't built yet.
- No per-repository authorisation: any VIEWER can see all repositories.
- Scans are queued in memory. A restart fails in-flight scans explicitly rather than resuming them.

## Known gaps (Phase 1)
- No inter-procedural data flow: an algorithm passed in from another method is `UNRESOLVED` (by design for now).
- Kotlin, Go, JS, C/C++ aren't scanned. No TLS endpoint or container image scanning yet.
- Python files with syntax errors are reported as errors. No partial findings come from them.
- Ground truth so far covers only hand-written fixtures. A real-repo benchmark is in Phase 3.
