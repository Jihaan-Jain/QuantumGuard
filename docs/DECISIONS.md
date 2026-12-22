# Key decisions

**D-001: The discovery engine is Python, not a Java service.** Analysis libraries (tree-sitter, `ast`,
pyca/cryptography) and the later ML work are Python. The Spring Boot API (Phase 2) consumes the engine's
JSON. That gives two deployables (API and engine/ML), not five microservices.

**D-002: Parse source code, never run it.** Python uses `ast` (the code is never imported), Java uses tree-sitter
(no compilation), and build files are parsed as data. This rules out type-resolved analysis. In exchange, scanning
a hostile repo is safe. See THREAT_MODEL.md.

**D-003: Quantum status is decided by rules, never by ML.** `algorithms.py` is the only place a status is assigned.
ML (Phase 3) can say "this unresolved call site is probably RSA signing" as a review hint, with its confidence shown.
It can't change a finding's status.

**D-004: Uncertainty is a first-class output.** `resolution` and `confidence` say how the algorithm was
determined. `UNRESOLVED` findings stay in the JSON report. They're left out of the CBOM (counted in a metadata
property) because a CBOM entry asserts an algorithm.

**D-005: Separate what a finding is from where it is.** Usage kind (active / import / comment / config /
dependency) and context (main / test / example) are independent axes. CI gating and the CBOM default to
active usage in main code.

**D-006: Ground truth is located by source substring, not line number.** This keeps it independent of the
scanner's output and stable when fixtures are edited.

**D-007: Standard output format.** Findings go out as CycloneDX 1.6 CBOM, checked against the official schema in
tests, so results can be compared with other tools such as IBM CBOMkit.

**D-008: Don't guess library defaults.** If a key size isn't in the code (e.g. no `initialize()`), it's left
empty rather than filled with a JDK or provider default. The one exception is the documented PyJWT/python-jose
`encode()` default of HS256, which is recorded with a note.

**D-009: The API runs the engine as a subprocess, not as a separate service.** The call uses an argument list
(no shell), a scrubbed environment (DB credentials never reach the child), a hard timeout that kills the whole
process tree, and a private temp directory. A network engine service only becomes worth it when scans need their
own scaling.

**D-010: Triage is keyed by (repository, finding fingerprint), not by scan.** An analyst's decision carries into
every later scan, so the same false positive isn't reviewed twice. Optimistic locking (`version`) stops two
analysts from silently overwriting each other.

**D-011: Accept CI uploads, but treat them as untrusted.** Pipelines can push `qg` reports (the deployment
model for customers who won't give a platform access to their source). Uploads are size-capped and validated
field by field, and a single bad finding rejects the whole report.

**D-012: Overload is refused, not buffered.** The scan executor has a bounded pool and queue, and a full queue
returns 503. On startup, scans left QUEUED/RUNNING are failed explicitly so nothing is left stuck.

**D-013: ML predicts a masked algorithm from real code, not synthetic risk labels.** Training labels come from
call sites the rules resolved in real repos, with the algorithm text masked so the model learns from
context. The target is the case rules can't handle (algorithm passed in from elsewhere). Rejected:
synthetic "risk score" labels, which would teach the model my own rules back. The cost is that labelled
sites are easier than unresolved ones, so I also trace a sample of real unresolved sites and report that
accuracy next to the CV figure.

**D-014: Simple model, chosen for honesty over a decimal point.** Grouped CV compared logistic regression,
bigrams, unweighted classes, calibrated linear SVM and complement NB. All landed within macro-F1 0.61–0.65,
inside fold-to-fold noise (sd 0.03–0.08), so I kept the simplest. One change did matter and has a clear
reason: predictions are limited to groups seen with the same API in the training fold (a `Mac` is never a
plain hash), taking macro-F1 from 0.643 to 0.668. BLAS is pinned to one thread: on this small sparse problem
threading made training ~35× slower.

**D-015: Risk is a sum of named, explained factors, not a model.** Every point has a sentence a reviewer can
check, and the weights are a written policy (docs/RISK_MODEL.md). Rejected: an ML risk score. There is no
ground truth for "quantum risk", so any learned score would encode my own assumptions with false precision.
HNDL points apply only to confidentiality uses (Mosca's inequality, 2035 policy deadline from the NIST IR 8547
draft). An unknown use is treated as confidentiality, and the reason says that is the worst case.

**D-016: Shared code inherits its consumers' context, and the graph comes from build files.** A library holds
no data of its own, so it is judged by the most demanding context among the repos that depend on it, and
every inherited value names its source. Edges come from package identity (what a repo publishes, from what
another declares), recomputed from the latest scans on each request. Rejected: manually drawn dependency edges,
which go stale. Test-scoped dependencies are excluded, because they never ship.

**D-017: The lab writes its own small JOSE layer and proves it against independent implementations.** Signing
and verifying are ~200 lines over the JDK, so every byte and every policy check is visible. Correctness comes
from interop tests: Nimbus for the classical algorithms in both directions, and Bouncy Castle against the JDK
for ML-DSA. Rejected: using a JOSE library for everything, because none of them supports ML-DSA yet (Nimbus
10.5 rejects it, and a test records that). ML-DSA comes from the JDK's SUN provider (JDK 25 LTS), so the
signing path uses no third-party crypto.

**D-018: Hybrid = JWS JSON multi-signature, and migration safety lives in the verifier.** One payload carries
both RS256 and ML-DSA signatures (RFC 7515 §7.2.1), which is standard today. Composite signatures are still a
draft. Every signature must verify, keys are pinned to one algorithm, and after a configurable cutoff a token
without a valid PQC signature is rejected. The stripping test shows why the cutoff, not the issuer, is what
makes hybrid secure.

**D-019: Enum dispatch resolves to a closed set, or not at all.** A field read inside its enum resolves to the
values of *every* constant, one finding per value, narrowed by `switch (this)` labels. The engine refuses (stays
`UNRESOLVED`) when any constant's value is unknown, a constructor is ambiguous, a parameter or local shadows the
field, or the code sits in a nested class. Reporting 5 of 6 algorithms as if they were all would be worse than
saying "unknown", because the risk model would score a set that is missing a member.

**D-020: Lab keys: encrypted file store now, KMS seam later.** Keys live behind `KeyRing`. On disk they are
PBKDF2 + AES-GCM with the AAD bound to `kid|alg`, and kids are RFC 7638 thumbprints, so a key file cannot be moved
or swapped silently. A retired key keeps its public part for the token-TTL window and loses its private part
immediately. A KMS/HSM backend would replace `EncryptedKeyStore` and sign remotely. It is not built here because it
needs cloud accounts or hardware, and vendors' ML-DSA support still differs.

**D-021: The agent is deterministic.** Plans come from engine findings, a knowledge base whose every claim cites a
test or standard, and recipes with explicit preconditions. Repository text never reaches a component that follows
instructions, so prompt injection has no target, and every investigation is reproducible in tests. An LLM planner
can be added behind the same gates (sandbox tests, rescan, four-eyes); choosing a provider is out of scope.

**D-022: The sandbox never gets network access; dependencies come from trusted image builds.** Repository tests run
offline against a toolchain baked into our images from pinned inputs (Maven local-repository tail, pip
requirements). The alternative, letting the repository's build resolve dependencies online, would run untrusted
build files and plugins with network egress. A build that needs more fails offline, visibly.

**D-023: Recipes are anchored edits against the baseline, applied all-or-nothing.** An edit must find its exact text
exactly once on its line, or nothing in that recipe is written. Commits are built by re-applying the edits of
recipes 1..k to the baseline, never by cherry-picking: neighbouring edits from different recipes made cherry-picks
conflict in the first live run, and re-applying makes "this recipe alone" well defined for culprit isolation.

**D-024: Four-eyes is enforced at three layers.** The agent refuses a self-approval, the API refuses before calling the
agent, and the database refuses `decided_by = requested_by`. Refusals are audited with `REQUIRES_NEW`, so the
transaction rollback caused by the refusal cannot erase its record.
