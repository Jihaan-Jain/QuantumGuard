# API (Phase 2)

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
| `GET /audit` | ADMIN | Append-only audit trail |
| `GET /actuator/health` | public | Liveness/readiness; `/actuator/prometheus`, `/metrics` need ADMIN |

Roles: `ADMIN > ANALYST > VIEWER`. `CI` is separate and can only upload.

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
