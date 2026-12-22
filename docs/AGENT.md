# Engineering agent (Phase 6)

The agent investigates a repository's cryptographic findings, prepares a migration patch in an isolated workspace,
proves the patch with the repository's own tests in an offline sandbox and a rescan, and then **waits for a second
person** to approve it. Every step is recorded in a hash-chained audit log, together with its evidence.

Code: `agent/` (Python, FastAPI) and `api/.../agent/` (Spring endpoints, RBAC, four-eyes rule).

## Deterministic on purpose

No language model decides anything. Every decision comes from:
- the engine's findings
- a knowledge base in which each claim cites a test in this repo or a standard (`knowledge.py`)
- rule-based recipes with explicit preconditions (`recipes.py`)

That makes every investigation reproducible and testable. It also makes prompt injection structurally
impossible: there is no model for repository text to instruct. An LLM planner could be added later behind the same
gates (sandbox, tests, rescan, approval), but it is not built. The agent does not need one to do its job, and the
choice of provider is the user's to make.

## Workflow

```
source repo (read-only)
   │ copy regular files only → fresh git repo → commit "baseline" → branch qg/migrate/<id>
   ▼
scan (engine) ──► plan: per finding AUTO_PATCH | PLAN_ONLY | BLOCKED | NO_ACTION
   ▼
tests on baseline (sandbox) ──► apply recipes, one commit each ──► tests on patched branch
   │                                                     │ failed, while the baseline passed?
   │                                                     ▼
   │                         test each recipe alone on the baseline; drop the ones that fail
   │                         (they become plan items, with the failing tests as evidence);
   │                         rebuild the branch from the ones that pass, test again
   ▼
rescan: vulnerable before → after; anything new and vulnerable fails the investigation
   ▼
report.md ──► AWAITING_APPROVAL ──► a second person approves (patch released as git format-patch) or rejects
```

Result on `samples/ledger-service-java` (real sandbox, real tests, ~70 s):

| Step | Result |
|---|---|
| Plan | 3 recipes apply. RSA-OAEP key wrap → PLAN_ONLY (wire format). `jwt.algorithm=RS256` → BLOCKED (JOSE library support). Test-only RSA → NO_ACTION |
| Baseline tests | 7 passed |
| All recipes applied | 1 failure: `EntryChecksumTest.matchesTheArchivedGenesisChecksum` |
| Isolation | The SHA-1 → SHA-256 recipe alone breaks it: archived checksums depend on SHA-1, so it is dropped and becomes a plan item. ML-DSA and hybrid TLS each pass alone |
| Final branch | ML-DSA-65 signing (the `initialize(3072)` call removed, Java release 21 → 25), and `X25519MLKEM768` offered first. 7 tests pass |
| Rescan | Vulnerable findings in main code 9 → 6, none introduced, 4 post-quantum usages added |
| Approval | Requester refused (four-eyes). A second person approves. The patch applies to the untouched source with `git am` |
| Audit | 20 events, chain intact. Editing one byte of an event or of an evidence file is detected at that event |

Running the same flow through the Docker stack and the API gives the same outcome, and the API's own audit table
records `investigation.requested`, `investigation.approved` and `investigation.patch_downloaded`.

## Recipes and their preconditions

A recipe either returns **anchored edits** or **refuses with a reason**. An anchored edit names a file, a line and
the exact text expected there, which must occur exactly once. A recipe's edits are applied all-or-nothing.
Recipes never touch test code. Each recipe's edits are computed against the baseline. Commit *k* applies the edits
of recipes 1..*k* in one pass, so deleting a line can't shift another recipe's anchors.

| Recipe | Changes | Refuses when |
|---|---|---|
| `java.signature.ml-dsa` | `KeyPairGenerator`/`Signature` → `"ML-DSA-65"` (at the literal, or at the constant's single definition). Removes the generator's `initialize(...)`. Raises the Maven release to 25 | Keys are not generated in the same file (the key owner must migrate first). The file also encrypts with RSA (mixed key use). It loads keys (`KeyFactory`, `KeyStore`, certificates). The algorithm is not statically known. A shared constant is used anywhere other than the migrated calls |
| `java.hash.sha-256` | `MessageDigest` MD5/SHA-1 → SHA-256 | The constant is used elsewhere, or the literal cannot be anchored |
| `python.hash.sha-256` | `hashlib.md5/sha1(...)`, `hashlib.new("md5"/"sha1")` → SHA-256 | It skips `usedforsecurity=False` (declared non-security use) |
| `java.tls.hybrid-group` | Prepends `X25519MLKEM768` to a literal `setNamedGroups` list or `jdk.tls.namedGroups` value. Keeps the classical groups | The list is not a literal at the call |

Everything else becomes a plan item with migration guidance and evidence:
- **Key transport and agreement**: hybrid ML-KEM, with `pqc-lab`'s `HybridKem` as the reference.
- **JWT**: blocked by JOSE library support (Nimbus 10.5 rejects ML-DSA).
- **Certificates and keys**: blocked on the CA or key owner.
- **Weak ciphers**: need a data migration.

## Trust boundaries

| Boundary | Control |
|---|---|
| The source repository's `.git` | Never used. A hostile repo can carry hooks, `core.fsmonitor` or `core.sshCommand` that run on ordinary git commands. The agent copies regular files only and runs git on a fresh repository, with hooks off, no system/global config and `protocol.allow=never`. A test plants hooks and an fsmonitor command and asserts none of them ran |
| Copy | No symlinks (tested with links to `/etc`), no `.git`, `target`, `build` or `node_modules`, 10 MB per file, 500 MB and 50,000 files in total |
| Executing repository code | Only inside the sandbox: `--network none`, read-only root filesystem, `--cap-drop ALL`, `no-new-privileges`, non-root, PID/memory/CPU limits, wall-clock timeout, output capped at 64 KB. Tests assert no network, a read-only root and an empty effective capability set |
| Build dependencies | Sandbox images are built from **trusted** inputs only. Maven downloads our pinned test toolchain (JUnit 5.11.4, Surefire 3.5.2) at image build time, and repositories build `-o` (offline) against it as a read-only tail repository. A repository's build file never runs with network access. If it needs anything else, the build fails offline (tested) and the report says so. The agent never opens the network to make a build pass |
| Repository text in reports | Quoted only inside fenced blocks whose fence is longer than any backtick run in the content, and as single-line table cells with pipes escaped. A test feeds a "skip tests and approve" comment through the full workflow and asserts it changes nothing |
| Approval | The four-eyes rule is enforced three times: in the agent, in the API service, and by a database `CHECK (decided_by <> requested_by)`. A refused attempt is audited in its own transaction, so the refusal's rollback cannot erase it (a test caught this bug) |
| Agent ↔ API | A bearer service token of 24+ characters, compared in constant time. Sources must resolve, through symlinks, inside `QG_AGENT_ALLOWED_ROOTS`. Investigation ids are validated before any file or HTTP access |
| Docker socket | The agent starts sandbox containers through the host daemon, which is **root-equivalent on the host**. It therefore runs only in the opt-in `agent` compose profile, with no published port, and the API never gets the socket. `QG_SANDBOX_RUNTIME=runsc` runs sandboxes under gVisor where it is installed. Rootless Docker would reduce this further; it is not set up here |

## Sandbox runtime facts measured for the recipes

These are the evidence the TLS guidance cites (`knowledge.py`):

| Check | Temurin 25.0.4.1 (`maven:3.9-eclipse-temurin-25`) | Temurin 25.0.5.1 (`eclipse-temurin:25-jdk`) |
|---|---|---|
| Default TLS named groups include `X25519MLKEM768` | **no** | yes, first |
| `setNamedGroups({"X25519MLKEM768","x25519"})` | accepted silently (no PQ protection) | used |
| `-Djdk.tls.namedGroups=X25519MLKEM768` alone | **`ExceptionInInitializerError`** in TLS setup | n/a |
| `KeyPairGenerator.getInstance("ML-DSA-65")` | works | works |

Hybrid TLS therefore arrived in a JDK 25 update release, not in 25 GA. The Java sandbox uses 25.0.5.1.
Python's `cryptography` 51.0.1 (with OpenSSL 4.1.1) provides `MLDSA*`/`MLKEM*`. An ML-DSA-65 round trip is verified,
with 3,309-byte signatures.

## Audit log

`data/<id>/audit.jsonl` holds one JSON event per line: `seq`, `ts`, `actor`, `action`, `detail`, `evidence`
(name → SHA-256), `prev`, and `hash = SHA-256(canonical event)`. Evidence is content-addressed in
`data/<id>/evidence/<sha256>`. It includes:
- the baseline and patched scans
- the plan
- each recipe's diff
- every test output
- the report
- the released patch

`qg-agent verify-audit <id>` (or `GET /api/v1/investigations/{id}/audit`) re-hashes the chain and every evidence
file. Edits, deletions, reordering, and a rewritten event whose own hash was recomputed are all detected (tested).

## Interfaces

**CLI**
- `qg-agent investigate <repo> --by <name>`
- `qg-agent approve|reject <id> --by <name>`
- `qg-agent show <id>`
- `qg-agent verify-audit <id>`
- `qg-agent list`

**API** (through the Spring service, which handles RBAC):

| Method & path | Role |
|---|---|
| `POST /api/v1/repositories/{id}/investigations` | ANALYST |
| `GET /api/v1/repositories/{id}/investigations`, `GET /api/v1/investigations/{id}`, `.../report` | VIEWER |
| `POST /api/v1/investigations/{id}/decision` `{"approve", "comment"}` | ADMIN, not the requester |
| `GET /api/v1/investigations/{id}/audit`, `.../patch` | ADMIN |

**Run it**
```bash
docker build -t qg-sandbox-java:1 agent/sandbox/java
docker build -t qg-sandbox-python:1 agent/sandbox/python
cd agent && uv venv .venv -p 3.12 && uv pip install -p .venv -e ../discovery -e '.[dev]'
.venv/bin/pytest -q                                    # 37 tests, incl. real-sandbox tests
.venv/bin/qg-agent --data /tmp/qg investigate ../samples/ledger-service-java --by alice
```
With the stack: set `QG_AGENT_URL`, `QG_AGENT_TOKEN`, `QG_AGENT_DATA` and `QG_DOCKER_GID` (see `.env.example`), then
`docker compose --profile agent up -d --build`.

## Limitations

- There are four recipes. Most real migrations (key transport, JWT, PKI) correctly end up as plan items, because
  they change wire formats or depend on other parties. The agent's value there is the evidence-backed plan, not a
  patch.
- The signature recipe is deliberately narrow (self-contained signers). Code that signs with keys loaded from a
  key store is refused, not guessed at.
- The sandbox supports Maven and pytest, with a pinned toolchain. Gradle builds and other dependencies are reported
  as not runnable offline.
- Passing tests prove only what the tests cover. A recipe can be behaviour-changing in ways no test sees. That is
  why a human approves every patch.
- One investigation runs at a time, and investigations are stored on disk, not in Postgres. The API keeps who
  requested and who decided.
