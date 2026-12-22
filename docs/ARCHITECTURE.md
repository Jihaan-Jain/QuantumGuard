# Architecture

```
            ┌────────────── discovery (Python, Phase 1) ──────────────┐
 repo  ──►  │ repo.walk ─► per-kind scanners ─► engine ─► report/CBOM │ ──► JSON findings
 (local,    │  (no symlinks,  java (tree-sitter, 2-pass)              │     CycloneDX 1.6 CBOM
  untrusted)│   size/binary   python (ast + import map)               │     CI exit code
            │   limits)       config / keymaterial / dependencies     │
            └─────────────────────────────────────────────────────────┘
                                       │
          Phase 2: Spring Boot API + PostgreSQL (scans, findings, triage state, RBAC)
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
