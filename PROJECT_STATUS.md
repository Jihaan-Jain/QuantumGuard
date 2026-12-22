# Project status

Target: ~30 days. One working vertical slice at a time, tests green before expanding.

| # | Phase | Status |
|---|---|---|
| 1 | Discovery engine: Java/Python/config/keys/deps → findings + CycloneDX CBOM | **Done** (86 tests; both samples P=R=1.0; CBOM schema-valid) |
| 2 | Enterprise API (Spring Boot + PostgreSQL): store scans, findings history, auth/RBAC | **Done** (16 tests on real Postgres; Docker stack verified) |
| 3 | ML triage: labelled real-repo dataset, TF-IDF+LogReg vs rules baseline, repo-grouped splits | Next |
| 4 | Dependency graph + explainable risk rules (exposure, data sensitivity, retention, dependents) | Planned |
| 5 | PQC lab: RSA→ML-DSA Spring signing service on JDK 24, JWS/JWT interop, benchmarks, failing cases | Planned |
| 6 | Engineering agent: sandboxed investigation, patch in isolated branch, tests, human approval, audit log | Planned |
| 7 | React dashboard, CI/CD, docs | Planned |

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
