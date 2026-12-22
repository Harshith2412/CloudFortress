# Testing guide

| suite | command | what it covers | classification |
|---|---|---|---|
| unit | `pytest backend/tests/test_controls.py test_risk.py test_findings_scope.py test_auth.py test_evidence_lab.py` | 60 controls × positive/negative, risk math, parsers, scope guard, token verification, redaction, audit chain, PKI/secret store/backup/DLP/nft | SIMULATED + LIVE_LOCAL file ops; OIDC CONTRACT_TESTED |
| integration | `make test-integration` | API security-negative, orchestration (approvals, idempotency, locking, retry, rollback, escalation), events, inventory, migrations | SIMULATED, real HTTP stack in-process |
| end-to-end | `make test-e2e` | seeded env → failing control → finding → risk → plan → approval → execution → re-verification → evidence → report; forced failure + rollback + recurrence; CLI | SIMULATED |
| scenarios | `make scenarios` | 32 benign lab scenarios, each in a fresh instance | per scenario |
| UI | `make ui-check` | real headless Chromium against a real uvicorn server: login, 15 pages, console errors, keyboard focus, screenshots | LIVE_LOCAL |
| migrations | `pytest backend/tests/test_migrations.py` | Alembic upgrade == models, `alembic check`, downgrade (SQLite only) | LIVE_LOCAL |

Counts reported anywhere in this repository are **runner outcomes** (JUnit), not function counts. Note that 121 of the 268 test cases
are catalog-driven per-control positive/negative/integrity checks (one parametrized function each). Mocking is limited to monkeypatching
an evaluator to raise; no external service is mocked to claim integration. Coverage is measured with pytest-cov over `backend/app`
(`main.py` excluded: 3-line ASGI entrypoint). Test data is the deterministic seed (`lab/seed/enterprise.json`) and fixtures in
`lab/fixtures/` (all synthetic; the CVE identifiers use the reserved-looking `CVE-2099-*` pattern so they cannot be mistaken for real advisories).
Live checks for local-core (Keycloak, PostgreSQL) are not part of the suite yet; see BUILD_STATE.md.
