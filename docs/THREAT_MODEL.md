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
| Unauthorised changes / production access | The agent never pushes to protected branches and has no production credentials. RBAC on the API. **Planned** |
| Credential leakage from the platform | Secrets from env/secret store only, never logged. Structured logs scrubbed. **Planned (Phase 2)** |
| Wrong results driving wrong decisions | Explicit resolution/confidence. ML can't set quantum status (D-003). Ground-truth evaluation in CI. **Done / ongoing** |
