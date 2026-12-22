# Project status

Target: ~30 days. One working vertical slice at a time, tests green before expanding.

| # | Phase | Status |
|---|---|---|
| 1 | Discovery engine: Java/Python/config/keys/deps → findings + CycloneDX CBOM | **Done** (101 tests; 3 samples P=R=1.0; CBOM schema-valid) |
| 2 | Enterprise API (Spring Boot + PostgreSQL): store scans, findings history, auth/RBAC | **Done** (31 tests with Phase 4, on real Postgres; Docker stack verified) |
| 3 | ML triage: algorithm suggestions for unresolved call sites, from a 52-repo pinned corpus, repo-grouped CV | **Done** (see `ml/reports/EVALUATION.md`) |
| 4 | Dependency graph + explainable risk rules (exposure, data sensitivity, retention, dependents) | **Done** (see `docs/RISK_MODEL.md`) |
| 5 | PQC lab: RSA→ML-DSA Spring signing service on JDK 24, JWS/JWT interop, benchmarks, failing cases | Planned |
| 6 | Engineering agent: sandboxed investigation, patch in isolated branch, tests, human approval, audit log | Planned |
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
