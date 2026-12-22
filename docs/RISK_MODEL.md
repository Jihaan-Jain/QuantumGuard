# Risk model (Phase 4)

The risk model answers one question: **which findings should we migrate first?** It is a written policy,
not a probability. Each score is a sum of named factors, and each factor carries a sentence explaining
it, so any ranking can be checked by hand. Code: `api/.../risk/RiskModel.java`. Every rule below is
covered by `RiskModelTest`, including the worked examples.

## Inputs

| Input | Source |
|---|---|
| Quantum status, usage kind, context (MAIN/TEST/EXAMPLE), primitive, operation, resolution | Discovery engine (deterministic) |
| Certificate expiry | Engine, parsed from the certificate |
| Triage state | Analysts (Phase 2) |
| Business criticality, data sensitivity, internet exposure, data retention, migration estimate | Repository registration (ADMIN) |
| Dependents (who uses this repo's packages) | Dependency graph built from scan inventories (below) |
| Deadline year | Policy, default **2035** (`quantumguard.risk.deadline-year`) |

The default deadline follows NIST IR 8547 (initial public draft, November 2024), which proposes
disallowing quantum-vulnerable public-key algorithms after 2035. It is a policy deadline, not a
prediction of when a cryptographically relevant quantum computer will exist. Set a stricter one if
your regulator requires it.

ML suggestions (Phase 3) are **not** an input. An unresolved finding is scored by its deterministic
status, which is `UNKNOWN`, and gets an "unresolved: verify" note (D-003).

## What the crypto protects (role)

Harvest-now-decrypt-later (HNDL) only threatens **confidentiality**: an attacker records encrypted
traffic today and decrypts it once a quantum computer exists. Forging a signature needs the quantum
computer at the moment of the attack, so signatures carry less urgency today.

| Role | Rule |
|---|---|
| CONFIDENTIALITY | primitive `pke`, `kem`, `key-agree`, `ae`, `block-cipher`, `stream-cipher`, or TLS |
| INTEGRITY | primitive `signature`, `mac`, `hash`; all certificates |
| UNKNOWN | key generation (a key pair can sign or encrypt), or no primitive. **Treated as confidentiality (worst case)**, and the reason says so |

## Factors

| Code | Points | When |
|---|---|---|
| `ALGORITHM` | 45 | `CLASSICALLY_WEAK`: broken or deprecated today (MD5, SHA-1, DES, TLS < 1.2) |
| | 35 | `QUANTUM_VULNERABLE`: RSA, ECC, DSA, DH |
| | 15 | `CONTEXT_DEPENDENT` / `UNKNOWN`: not determined statically |
| `HNDL_MOSCA_EXCEEDED` | 20 | quantum-vulnerable, confidentiality, and retention + migration > years to deadline |
| `HNDL_WITHIN_WINDOW` | 5 | same, but still inside the window |
| `LONG_LIVED_CERTIFICATE` | 10 | quantum-vulnerable certificate valid past the deadline year |
| `DATA_SENSITIVITY` | 0 / 4 / 8 / 12 | PUBLIC / INTERNAL / CONFIDENTIAL / RESTRICTED (confidentiality roles only) |
| `BUSINESS_CRITICALITY` | 0 / 3 / 6 / 9 | LOW / MEDIUM / HIGH / CRITICAL |
| `INTERNET_FACING` | 8 | repository is reachable from the internet |
| `BLAST_RADIUS` | 4 per dependent, max 12 | other repositories depend on this one (transitively) |
| `NON_PRODUCTION_CODE` | score × 0.25 | TEST / EXAMPLE code: not shipped |

Score is capped at 100. Bands: **CRITICAL ≥ 70**, **HIGH ≥ 50**, **MEDIUM ≥ 30**, LOW > 0.

Score 0, with a reason: comments, imports and dependency declarations (inventory, not use), findings
triaged FALSE_POSITIVE, and quantum-resistant or PQC algorithms. Other triage states add a 0-point note.

### Mosca's inequality

If **x + y > z** the data is already at risk:
- **x**: how long the data must stay secret (the repository's `dataRetentionYears`)
- **y**: how long migration will take (`migrationYears`, else the policy default of 3)
- **z**: years left until the deadline year

Data encrypted today with RSA or ECDH, and still sensitive after the deadline, can be recorded now
and decrypted later. Example (2026, deadline 2035): 10 years retention + 3 years migration = 13 > 9.

The boundary is strict. 6 + 3 = 9 is **not** exceeded.

## Shared code inherits its consumers' context

A library has no data of its own: the data of every service that uses it flows through it. So a
repository is judged in its **effective context**, the most demanding value of each attribute across
itself and all its transitive dependents. Each inherited value is named in the reason, for example
"RESTRICTED data (inherited from payments-gateway)".

As a result, a vulnerable shared library ranks above each of its consumers. That is the intended
signal: fixing the library once fixes it for every consumer.

## Dependency graph

The engine reports what each repository **publishes** (its own package URLs, from `pom.xml` /
`pyproject.toml`) and what it **depends on** (all declared dependencies, not only crypto). Rules:
- Test-scoped Maven dependencies, Gradle `test*` configurations, dev, test and docs extras, and
  `requirements-dev.txt`-style files are excluded. They don't ship, so they add no blast radius.
- Build files under test fixtures don't count.
- Unresolvable `${...}` coordinates are skipped, never guessed.

Repo A depends on repo B when A's latest completed scan declares a package that B's latest completed
scan publishes. Transitive dependents come from a cycle-safe breadth-first walk.

Checked against the 52-repo Phase 3 corpus, the graph finds 46 real cross-repo edges, for example
`ws-wss4j → santuario xmlsec`, `cxf → ws-wss4j`, `keycloak → xmlsec`, `python-jose → python-rsa`.

## Worked examples (asserted in `RiskModelTest`)

Context: CRITICAL, RESTRICTED, internet-facing, 10 years retention, 3 years migration, 9 years to 2035.

| Finding | Factors | Score |
|---|---|---|
| RSA-OAEP encryption | 35 + 20 Mosca + 12 + 9 + 8 | **84 CRITICAL** |
| RS256 JWT signature | 35 + 9 + 8 (no HNDL, no sensitivity) | **52 HIGH** |
| Same RSA encryption in a TEST file | round(84 × 0.25) | **21 LOW** |
| Library with 5 dependents, inherited context | 84 + 12 blast radius | **96 CRITICAL** |

## Limitations (stated, not hidden)

- The weights are a policy choice, tuned so the order matches how a security team would triage
  (HNDL-exposed confidentiality > broken today > signatures > undetermined > test code). They are
  not calibrated against incident data, and none exists for quantum attacks.
- Ties are common. Six payments findings score 84, and within a band order means little.
- A repository's own coordinates are taken from what its build files claim. An uploaded report could
  claim to publish someone else's package and fake an edge (see THREAT_MODEL).
- Gradle projects publish no coordinates yet (needs `settings.gradle` plus `group`), so they appear only
  as consumers. npm, Go and others are not covered yet.
- Risk is computed on read from the latest completed scan. That is fine for hundreds of repositories,
  but at thousands it would need materialised scores.
