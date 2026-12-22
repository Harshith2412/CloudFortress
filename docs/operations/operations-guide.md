# Operations guide

Commands marked ✔ were executed in the build environment; ✘ were not (prerequisite unavailable).

## Provisioning and startup (simulation) ✔
```bash
make doctor                         # prerequisites per profile
PIP_FLAGS=--break-system-packages make bootstrap   # pinned deps; prints operator passwords ONCE
make sim-up                         # http://127.0.0.1:8000/ui/  (loopback only)
export CF_URL=http://127.0.0.1:8000 CF_USER=admin1 CF_PASSWORD='<printed by bootstrap>'
make seed && make assess
```
## Health and monitoring ✔
`GET /api/v1/health` (liveness), `GET /api/v1/ready` (DB reachable), `GET /api/v1/metrics` (Prometheus text; admin/service/auditor).
Watch `cloudfortress_jobs_needs_attention` > 0 and open incidents. Every response carries `X-Correlation-ID`, also stored in audit events.

## Remediation operations ✔
Preview → approve → execute → inspect: `cli/cloudfortress.py preview <workflow> <target> --param k=v`, `approve <plan>` (approver),
`execute <plan>` (operator), `job <job>`. Workflow reference: `docs/operations/workflows.md`. A job in `needs_attention` blocks
further changes to that target until reviewed; follow `security/runbooks/RB-07-misconfiguration-drift.md`.
Queued jobs (`?wait=false`) are processed by `POST /api/v1/worker/run`; after a crash use `?recover=true`, which moves `running`
jobs to `needs_attention` instead of re-running them.

## Account lifecycle
Simulation operators: `lab/runtime/.operators.json` (scrypt hashes, mode 0600). To rotate: delete the file and re-run bootstrap
(invalidates all passwords). Disable an operator by setting `"disabled": true` and restarting the server: the directory is loaded at
startup and consulted on every token verification, so existing tokens of that operator then fail. local-core: manage users in Keycloak; assign realm roles and the `department` attribute ✘.

## Secrets and certificates ✔
Signing key `lab/runtime/.sim_signing_key` (0600, auto-generated). Lab secret store and CA under `lab/runtime/{secrets,pki}`; rotate a
lab secret with workflow `rotate-service-secret`, renew a lab cert with `renew-certificate`. Nothing secret lives in the repository.

## Backup and restore ✔
Lab datasets: workflow `restore-dataset-from-backup` (encrypted archive → isolated staging → checksum + record count → promote).
Control-plane DB (SQLite): online copy with the SQLite backup API, row counts verified — exercised by `scripts/measure.py`
(`control_plane_db_restore` in metrics). For PostgreSQL use `pg_dump -Fc` / `pg_restore` into a separate database and compare
row counts ✘.

## Upgrades
1. `make evidence` on the current version (baseline). 2. Update `requirements.lock`; run `make security-check test`.
3. `alembic -c backend/alembic.ini upgrade head` (CF_DATABASE_URL set). 4. Re-run `make evidence` and compare.

## Configuration changes
Controls: edit `security/controls/catalog.yaml` (bump `version`), add evaluator + fault, run `make test`. The catalog SHA-256 is
recorded in every assessment result. Zone policy and risk policy: `security/policies/`.

## Decommissioning
`make local-down` (if Compose was used) then `make teardown` — removes only this project's runtime paths; recorded `evidence/runs`
is kept. Cloud: `tofu destroy` with the same tfvars ✘ (never applied).
