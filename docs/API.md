# API (Phases 2, 4 and 6)

Base path `/api/v1`. HTTP Basic, stateless. Errors are RFC 7807 problem details. Every response carries `X-Request-Id`.

| Method & path | Role | Purpose |
|---|---|---|
| `POST /repositories` | ADMIN | Register a repo (path must be inside `QG_ALLOWED_ROOTS`) + business context |
| `PUT /repositories/{id}` | ADMIN | Update path/context (name is immutable) |
| `GET /repositories`, `GET /repositories/{id}` | VIEWER | List / read |
| `POST /repositories/{id}/scans` | ANALYST | Queue an async scan → `202` + `Location` |
| `POST /repositories/{id}/scans/upload` | CI, ANALYST | Ingest a report produced in CI: `{"report": <qg json>, "cbom": <optional>}` |
| `GET /repositories/{id}/scans` | VIEWER | Scan history |
| `GET /scans/{id}` | VIEWER | Status, summary, engine errors |
| `GET /scans/{id}/findings` | VIEWER | Paged; filters `quantumStatus usageKind context needsReview algorithm path triage` |
| `GET /scans/{id}/cbom` | VIEWER | CycloneDX 1.6 (`application/vnd.cyclonedx+json`) |
| `GET /scans/{id}/diff` | VIEWER | Findings introduced/resolved vs the previous completed scan |
| `GET /findings/{id}` | VIEWER | One finding with triage |
| `PUT /findings/{id}/triage` | ANALYST | `{"state", "comment", "version"}`; FALSE_POSITIVE/ACCEPTED_RISK need a comment; stale `version` → 409 |
| `GET /graph` | VIEWER | Repository dependency graph: nodes (published package URLs) and edges `consumer → provider` with the linking packages |
| `GET /repositories/{id}/dependents` | VIEWER | Direct and transitive dependents (who is affected if this repo's crypto changes) |
| `GET /repositories/{id}/risk?limit=50` | VIEWER | Effective context (with what was inherited, from whom), Mosca result, findings ranked by score, each with its factors |
| `GET /risk` | VIEWER | Portfolio: every repository ranked by its highest score, with band counts and its top finding explained |
| `GET /audit` | ADMIN | Append-only audit trail |
| `POST /repositories/{id}/investigations` | ANALYST | Start an agent investigation → `202` (needs `QG_AGENT_URL`/`QG_AGENT_TOKEN`, else `503`) |
| `GET /repositories/{id}/investigations` | VIEWER | Investigations of a repository: who requested, who decided |
| `GET /investigations/{id}`, `GET /investigations/{id}/report` | VIEWER | State (plan, tests, rescan) / Markdown report |
| `POST /investigations/{id}/decision` | ADMIN | `{"approve", "comment"}`; the requester can never decide (`409`); decided once only |
| `GET /investigations/{id}/audit`, `GET /investigations/{id}/patch` | ADMIN | Agent's hash-chained audit (verified on read) / approved patch (`git am`) |
| `GET /actuator/health` | public | Liveness/readiness; `/actuator/prometheus`, `/metrics` need ADMIN |

Roles: `ADMIN > ANALYST > VIEWER`. `CI` is separate and can only upload.

Repository registration accepts an optional `migrationYears` (0–30), Mosca's *y*. When absent, the policy
default (3) applies. Uploaded reports may include the engine's `project` inventory
(`{"components": [purl], "dependencies": [purl]}`). Each entry must be a `pkg:maven` or `pkg:pypi` URL, and
any invalid entry rejects the whole upload. Scoring rules: [RISK_MODEL.md](RISK_MODEL.md).

## Try it

```bash
cp .env.example .env            # then change the passwords
docker compose up -d --build    # API on http://localhost:8090, samples mounted read-only at /repos/samples
U=admin:change-me-admin; A=analyst:change-me-analyst
curl -u $U -H 'Content-Type: application/json' localhost:8090/api/v1/repositories -d '{
  "name":"payments-gateway","localPath":"/repos/samples/payments-gateway-java","ownerTeam":"payments",
  "businessCriticality":"CRITICAL","dataSensitivity":"RESTRICTED","internetFacing":true,"dataRetentionYears":10}'
curl -u $A -X POST localhost:8090/api/v1/repositories/<repo-id>/scans
curl -u $A "localhost:8090/api/v1/scans/<scan-id>/findings?quantumStatus=QUANTUM_VULNERABLE&context=MAIN"
```
