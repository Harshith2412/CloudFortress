# API reference

Machine-readable schema: `docs/api/openapi.json` (exported from the running app; 51 paths). Interactive docs at `/api/docs` when the server runs.

**Authentication.** `Authorization: Bearer <token>`. Simulation: `POST /api/v1/auth/login {"username","password"}` → `{access_token, expires_in}`.
OIDC: obtain a Keycloak access token for audience `cloudfortress-api`.

**Errors.** JSON `{"error": "..."}` or FastAPI `{"detail": ...}` for validation. 401 bad/missing token · 403 role missing ·
404 not found *or outside your department* · 409 state conflict (unapproved, stale, expired, locked, idempotency reuse) · 413 too large ·
422 invalid input/prerequisite · 429 rate limited · 500 generic with `correlation_id`.

**Pagination.** List endpoints accept `offset` (≥0) and `limit` (bounded per endpoint) and return `{total, offset, limit, items}`.
Findings are returned in risk order (score desc, KEV, criticality, first seen, id).

**Idempotency.** `POST /plans/{id}/execute` requires `Idempotency-Key` (≤128 chars). Same key + same plan → the original job (HTTP 200,
`created:false`); same key + different plan → 409.

**Workflow semantics.** `POST /plans` returns `plan_version` and `plan_hash`. Approve with exactly those values. `PUT /plans/{id}` creates
a new version and voids prior approvals. Execution revalidates the hash against the live target and rejects stale plans.

| area | endpoints (prefix `/api/v1`) | permission |
|---|---|---|
| auth/meta | `POST /auth/login`, `GET /me`, `GET /health`, `GET /ready`, `GET /metrics` | public / any / admin,service,auditor |
| overview | `GET /status`, `GET /lab/topology` | read |
| inventory | `GET /assets[/{id}]`, `POST /inventory/sync`, `POST /inventory/import`, `GET /inventory/issues`, `GET /identities`, `GET /grants` | read / inventory_write |
| controls | `GET /controls`, `POST /assessments`, `GET /assessments`, `GET /evaluations` | read / assess |
| findings | `GET /findings[/{id}]`, `POST /findings/import`, `POST /scans/{asset}`, `POST /findings/{id}/triage`, `POST /findings/{id}/verify`, `POST /targets/validate` | read / ingest / assess |
| events | `POST /events`, `GET /events`, `POST /monitor`, `POST /dlp/scan` | ingest / read / assess |
| incidents | `GET/POST /incidents`, `POST /incidents/{id}/{assign,note,triage,contain,recover,close}`, `GET /runbooks` | read / incident |
| change | `GET /workflows`, `POST/GET /plans`, `GET/PUT /plans/{id}`, `POST /plans/{id}/approvals`, `POST /plans/{id}/execute`, `GET /jobs[/{id}]`, `POST /worker/run` | read / plan / approve / execute |
| exceptions | `GET/POST /exceptions`, `POST /exceptions/{id}/decision` | read / exception_request / exception_approve |
| evidence | `GET /evidence`, `GET /evidence/{id}/verify`, `GET /audit`, `GET /audit/verify`, `GET /reports/summary?fmt=json|csv|md`, `GET /integrations` | read / read_audit / report |
| lab (simulation only) | `POST /lab/seed`, `GET/POST /lab/faults`, `POST /lab/clock`, `POST /lab/hooks`, `POST /dlp/canary` | admin |

Example:
```bash
TOKEN=$(curl -s -X POST localhost:8000/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"operator1","password":"…"}' | jq -r .access_token)
curl -s -X POST localhost:8000/api/v1/plans -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"workflow":"restore-app-config","target":"hr-portal","params":{}}'
```
