# Threat model

Assets: the host running scans, credentials available to it (Git tokens, later DB/API secrets), scan
integrity (results that aren't silently wrong), and secrets found inside scanned repos.

All repository content (code, configs, build files, docs, commit messages) is **untrusted input**.

| Threat | Mitigation (status) |
|---|---|
| Code execution via scanning (malicious `conftest.py`, `setup.py`, build plugins) | Parse-only: `ast`, tree-sitter, XML/TOML parsers. Nothing is imported, compiled or built. Covered by `test_scanned_code_is_never_executed`. **Done** |
| Path escape via symlinks | Symlinks are never followed and are listed as skipped. **Done (tested)** |
| Resource exhaustion (huge/binary files) | Per-file size cap, binary detection, ignored vendor/build dirs. **Done (tested)**. Per-scan time budget: Phase 2 |
| XXE / entity expansion in `pom.xml` | Python's expat doesn't fetch external entities and has built-in protection against entity-expansion bombs. **Tested for XXE** |
| Malformed certificates/keys | Parsed by pyca/cryptography (Rust parsers). Failures become `UNRESOLVED` findings, not crashes. **Done** |
| Leaking secrets found in the repo | Private key bytes are never copied into findings (`[REDACTED]`). Secret-named config keys are never inspected. Keystores are never opened. **Done (tested)** |
| Prompt injection via repo content (Phase 6 agent) | Repo text is passed to the agent only as quoted data. Tools are allow-listed. Every patch goes to an isolated branch and needs human approval. Actions are logged. **Planned** |
| Scanning arbitrary server paths via the API | Repository paths must be inside configured roots. They're canonicalised with `toRealPath` (defeats `..` and symlinks) and re-checked before every scan. **Done (tested)** |
| Engine subprocess abuse / leakage | Argument list, no shell. The environment is scrubbed (DB password never passed). Hard timeout kills the process tree. The container runs as non-root and mounts repos read-only. **Done (tested)** |
| Malicious or oversized CI uploads | Upload role is limited to uploads. Content-Length cap. Field-level validation with bounded string lengths, and the whole report is rejected on any error. **Done (tested)** |
| Unauthorised changes / production access | RBAC on every endpoint (deny by default). An audit event is written in the same transaction as each change. The agent (Phase 6) will never push to protected branches. **API done (tested), agent planned** |
| Credential leakage from the platform | No secrets committed (`.env` ignored, compose fails without them). Passwords are bcrypt-hashed in memory. Error responses never include internal exception text. **Done**. Secret-store integration: planned |
| Malicious corpus repos (ML data collection) | Clones are shallow, at pinned commits, with no submodules, LFS smudge off, `core.hooksPath=/dev/null` and local `file://` transport blocked. Corpus code is only parsed, never executed or installed. **Done** |
| Tampered model file | `joblib` is pickle, so loading it runs code. The model is never downloaded. It is built locally by `qg-ml train` and only loaded from a configured path. **Done (by design)**. Signed artifacts: planned |
| Report paths escaping the repo (`qg-ml suggest`) | Report paths are treated as data. Each is resolved and must stay inside `--repo`. **Done (tested)** |
| Graph poisoning via uploaded inventories | A report can claim to publish any package URL and fake an edge, inflating or hiding blast radius. Package URLs are validated (maven/pypi syntax, bounded size and count, all-or-nothing). Only CI/ANALYST can upload, and every edge names the package that created it, so a bogus claim is visible. **Validation done (tested)**. Per-repo namespace ownership: planned |
| PQC lab: signature stripping / downgrade in hybrid tokens | All signatures must verify. Keys are pinned to one algorithm, `none` is refused, `crit` and unprotected headers are rejected. A cutoff (or `require-post-quantum`) makes a missing ML-DSA signature fatal. **Done (tested)**. Before the cutoff a stripped token is still accepted, by design and documented |
| PQC lab: open signing endpoint (token mint) | Issuing requires the issuer account, whose credentials have no default (startup fails without them). Verify and JWKS are public and read-only. Key rotation also requires the issuer account. **Done (tested)** |
| PQC lab: signing key theft from disk | Private keys are encrypted at rest (PBKDF2-HMAC-SHA256 600k → AES-256-GCM, AAD `kid\|alg`), files `0600`, written atomically. Startup fails on tampering, swapped files or a mismatched pair. Retired keys keep no private part. `pqc-lab/keys/` is gitignored. **Done (tested)**. A decrypted key still sits in process memory; KMS/HSM signing: not done |
| PQC lab: TLS downgrade to classical key exchange | Shown, not prevented: a JDK 25 server with default groups serves old clients over x25519 without a warning. Mitigation is a hybrid-only group list once clients are inventoried. The engine flags group lists with no PQ group. **Documented** |
| Wrong results driving wrong decisions | Explicit resolution/confidence. ML can't set quantum status (D-003). Ground-truth evaluation in CI. **Done / ongoing** |
