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
