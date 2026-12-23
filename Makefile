# CloudFortress — run `make help`. Default profile: simulation (no containers, no cloud, no credentials).
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
PY ?= python3
export PYTHONPATH := $(CURDIR)/backend
RUN ?= evidence/runs/$(shell date -u +%Y%m%dT%H%M%SZ)
CF_URL ?= http://127.0.0.1:8000

.PHONY: help doctor bootstrap sim-up seed demo assess test test-integration test-e2e lint security-check evidence report local-up local-down teardown package scenarios measure ui-check

help: ## list targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

doctor: ## check prerequisites and report what each profile can use
	@bash scripts/doctor.sh

bootstrap: ## install pinned deps, create local operator accounts (passwords printed once) and signing key
	@bash scripts/bootstrap.sh

sim-up: ## start the API+UI on 127.0.0.1:8000 (simulation profile)
	@test -f lab/runtime/.operators.json || { echo "run 'make bootstrap' first"; exit 1; }
	CF_PROFILE=simulation CF_AUTH_MODE=sim $(PY) -m uvicorn app.main:app --host 127.0.0.1 --port 8000

seed: ## reset and seed the simulated enterprise via the API (needs CF_USER/CF_PASSWORD of an admin)
	$(PY) cli/cloudfortress.py --url $(CF_URL) seed --reset

assess: ## run a control assessment via the API
	$(PY) cli/cloudfortress.py --url $(CF_URL) assess

demo: ## reproducible end-to-end demo + forced-failure rollback (isolated, self-contained)
	$(PY) scripts/demo.py --out evidence/demo

scenarios: ## run all 32 lab scenarios
	$(PY) lab/scenarios/run_scenarios.py --out evidence/scenarios

test: ## full automated test suite with coverage
	$(PY) -m pytest -q --cov --cov-report=term

test-integration: ## API/integration tests only
	$(PY) -m pytest -q backend/tests/test_api_security.py backend/tests/test_jobs_api.py backend/tests/test_events_inventory_api.py backend/tests/test_workflows_api.py backend/tests/test_migrations.py

test-e2e: ## end-to-end tests
	$(PY) -m pytest -q backend/tests/test_e2e.py backend/tests/test_cli.py

lint: ## ruff lint + JS syntax check
	ruff check .
	node --check frontend/dist/app.js

security-check: ## secret scan, bandit (gate: medium+), dependency audit
	$(PY) scripts/secret_scan.py
	bandit -q -r backend/app cli -ll
	pip-audit -r requirements.lock --progress-spinner off

measure: ## small-scale latency/throughput/recovery measurements on this host
	$(PY) scripts/measure.py --out evidence/metrics.json

ui-check: ## real headless-browser UI check (needs node + puppeteer + chromium)
	$(PY) scripts/ui_check.py evidence/ui

evidence: ## full evidence pipeline into evidence/runs/<timestamp>
	$(PY) scripts/evidence.py --run-dir $(RUN)

report: ## regenerate reports/FINAL_ENGINEERING_REPORT.md from the latest evidence run
	$(PY) scripts/make_report.py

local-up: ## local-core profile via Compose (requires Docker; NOT verified in build environment)
	@command -v docker >/dev/null || { echo "docker not installed: local-core unavailable"; exit 1; }
	@test -f .env || { echo "copy .env.example to .env and set secrets"; exit 1; }
	docker compose --profile local-core up -d --build

local-down: ## stop local-core containers (project-scoped)
	@command -v docker >/dev/null || { echo "docker not installed"; exit 1; }
	docker compose --profile local-core --profile local-extended down

teardown: ## remove ONLY CloudFortress runtime state (lab/runtime, local DB, evidence/store); keeps evidence/runs
	@bash scripts/teardown.sh

package: ## build ../CloudFortress_Complete.zip with manifest + checksum, then verify extraction
	$(PY) scripts/package.py

.PHONY: product-test product-demo product-serve
product-test: ## independent multi-tenant product/security tests
	$(PY) -m pytest -q tests_product
product-demo: ## local authorization + simulated posture + real signature verification
	$(PY) -m product_security.demo
product-serve: ## loopback-only product API (startup prints new lab tokens)
	$(PY) -m product_security
