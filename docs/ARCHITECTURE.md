# Architecture

```
            ┌────────────── discovery (Python, Phase 1) ──────────────┐
 repo  ──►  │ repo.walk ─► per-kind scanners ─► engine ─► report/CBOM │ ──► JSON findings
 (local,    │  (no symlinks,  java (tree-sitter, 2-pass)              │     CycloneDX 1.6 CBOM
  untrusted)│   size/binary   python (ast + import map)               │     CI exit code
            │   limits)       config / keymaterial / dependencies     │
            └─────────────────────────────────────────────────────────┘
                                       │
          Phase 2: Spring Boot API + PostgreSQL ──► runs `qg` as a subprocess  (see below)
          Phase 3: ML service (FastAPI) classifies UNRESOLVED / ambiguous findings
          Phase 4: dependency graph + deterministic risk rules
          Phase 5: PQC lab (JDK 24 ML-DSA / ML-KEM)   Phase 6: agent   Phase 7: React dashboard
```

## Discovery engine modules (`discovery/src/quantumguard_discovery/`)

| Module | Responsibility |
|---|---|
| `algorithms.py` | Deterministic catalog: raw string → family, primitive, quantum status, params |
| `models.py` | `Finding` and enums (usage kind, context, resolution, operation), stable IDs |
| `repo.py` | Safe traversal, file-kind and MAIN/TEST/EXAMPLE classification |
| `scanners/java.py` | Pass 1 indexes `static final` constants repo-wide; pass 2 finds JCA/JWT usage and follows `initialize/init/initSign` on the same variable |
| `scanners/python.py` | Resolves import aliases to fully qualified names, then matches a rule table; folds hash parameters into the parent operation |
| `scanners/config.py`, `keymaterial.py`, `dependencies.py` | Config values, certs/keys, build files |
| `engine.py` | Orchestration, per-file error isolation, dependency ↔ import correlation, summary |
| `cbom.py` | CycloneDX 1.6 export (algorithms, certificates, key material, libraries) |
| `evaluate.py` | Precision/recall against ground truth located by source substring |

## Engineering agent (`agent/`, package `quantumguard_agent`, Python)

| Module | Responsibility |
|---|---|
| `workspace` | Copy of the source (regular files only) → fresh git repo, baseline commit, migration branch; locked-down git |
| `knowledge` | Finding → category; migration target, steps and cited evidence per category |
| `recipes` | Anchored, precondition-checked code changes, or refusals with reasons |
| `planner` | Per-finding decision: AUTO_PATCH / PLAN_ONLY / BLOCKED / NO_ACTION |
| `sandbox` | Hardened offline `docker run` of Maven/pytest; JUnit XML results |
| `investigate` | Workflow, culprit isolation, rescan, approval; `Store` on disk |
| `audit` | Hash-chained JSONL plus content-addressed evidence; `verify` |
| `report`, `service`, `cli` | Markdown report (quoted repo text), FastAPI service, `qg-agent` |

The Spring API (`api/.../agent/`) is the front door: users, RBAC, four-eyes, its own audit events; it calls the
agent with a service token.

## PQC lab (`pqc-lab/`, package `dev.quantumguard.pqclab`, JDK 25)

| Package | Responsibility |
|---|---|
| `jose` | `JwsAlgorithm` (JCA configuration per JOSE alg), `Jws` (compact + JSON multi-signature), `Jwk` (RSA/EC/OKP/AKP), `KeyRing` |
| `jose` (keys) | `KeyRing` (one active key per alg, rotation window, thumbprint kids) over `EncryptedKeyStore` (on-disk, encrypted at rest) |
| `kem` | `HybridKem`: X25519 + ML-KEM-768 envelope encryption |
| `verify` | `TokenVerifier` + `VerificationPolicy`: kid pinning, all signatures must verify, PQC cutoff, claims last |
| `web` | Token issuing/verification endpoints, a bearer-protected resource, JWKS, security |

## Enterprise API (`api/`, package `dev.quantumguard.api`)

| Package | Responsibility |
|---|---|
| `repository` | Registered codebases + business context. `PathPolicy` confines paths to allowed roots |
| `scan` | `ScanService` (start/upload/diff), `ScanRunner` (async worker, restart recovery), `ProcessEngineClient` (subprocess), `ScanIngestionService` (validates and stores reports in one transaction) |
| `finding` | Filtered, paged queries (JPA Specifications). Triage keyed by fingerprint, with optimistic locking |
| `graph` | Repo→repo dependency graph from scan inventories (one SQL join over latest completed scans), transitive dependents |
| `risk` | `RiskModel` (pure, explainable rules), `RiskService` (effective context inherited from dependents, Mosca), portfolio |
| `audit` | Append-only audit trail, written in the same transaction as the change |
| `config` | Typed settings (fail fast if missing), security/RBAC, bounded scan executor, request-id filter |

Tables: `code_repository`, `scan` (summary/CBOM/errors as jsonb), `finding`, `finding_triage`, `audit_event`,
`scan_package` (published/declared package URLs per scan). Flyway `V1__init.sql` and `V2__dependency_graph_and_risk.sql`,
Hibernate in `validate` mode.
