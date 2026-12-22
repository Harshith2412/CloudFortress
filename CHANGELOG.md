# Changelog

## 0.1.0 — 2026-12-22
* Initial delivery: control plane (FastAPI/SQLAlchemy/Alembic), deterministic simulator, 60-control catalog,
  18 remediation workflows, 32 lab scenarios, 10 runbooks, CLI, browser UI, evidence pipeline, IaC templates.
* Security fixes during build: upgraded FastAPI/Starlette, PyJWT and pytest after pip-audit reported known advisories;
  XML parsing moved to defusedxml.
* Logic fixes found by the demo: two-phase assessment (finding-store controls evaluated after finding updates);
  VUL-02 triage window and meta-finding exclusion; closure of findings whose subject is no longer applicable.
