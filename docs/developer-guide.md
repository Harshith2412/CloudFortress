# Developer guide

**Layout.** `backend/app` (api, auth, policies, simulator, workflows, jobs, risk, findings, evidence, integrations, services.py),
`backend/tests`, `backend/migrations` (Alembic), `cli/`, `frontend/dist` (no build step), `lab/` (seed, fixtures, scenarios, topology),
`security/` (controls, policies, detections, runbooks, threat model), `infrastructure/`, `scripts/`, `docs/`, `evidence/runs/`.

**Local tooling.** Python ≥3.11, `pip install -r requirements.lock` (+ bandit, pip-audit for `make security-check`), Node (UI syntax check,
browser check), optionally ansible-core. Hashes are not pinned in `requirements.lock`; for release builds generate a hash-locked file with
`pip-compile --generate-hashes` and install with `--require-hashes`.

**Adding a control.** 1) entry in `security/controls/catalog.yaml` (id, version, target, severity, evidence, expected, mappings, tests.subject,
tests.fault); 2) evaluator decorated `@control("ID")` in `policies/evaluators.py` returning `unknown` when observations are missing;
3) fault in `simulator/faults.py`; 4) `make test` — the catalog-driven tests pick it up; 5) `python3 scripts/gen_docs.py`.

**Adding a workflow.** Subclass `Workflow` in `workflows/catalog.py`: `prerequisites`, `snapshot`, `changes` (deterministic — it feeds the
plan hash), `apply`, `postcondition` (prefer policy re-check via `verify_controls`), `rollback` or `reversible = False`. Register in
`WORKFLOWS` and add a case to `backend/tests/test_workflows_api.py::CASES`.

**Adding an adapter.** Produce the existing observation/finding shapes; route targets through `ScopeGuard`; enforce timeouts; map failures to
`unknown`; add fixture tests; record status honestly in `integrations/manifest.yaml`.

**Conventions.** ruff clean (config in `pyproject.toml`), no shell subprocesses, no secrets in code or fixtures, typed Pydantic request models,
404 for out-of-scope objects, audit every privileged mutation.

**Release.** `make lint security-check test` → `make evidence` → `python3 scripts/make_report.py` → `make package`; record the ZIP SHA-256.
