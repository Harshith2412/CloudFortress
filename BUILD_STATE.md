# BUILD_STATE

Last updated: 2026-12-22 (session 2). Workspace: `/home/claude/CloudFortress`. Profile exercised: **simulation** only.

## Environment (as inspected)
Linux x86_64 container, 1 CPU, 3.9 GiB RAM, Python 3.12.3, Node present, OpenSSL present, headless Chromium (Puppeteer) present.
Not available: Docker/Podman, Go, PowerShell, nft, tshark. Obtained during build: ansible-core 2.17.7 (PyPI), OpenTofu 1.8.8 (GitHub
release, SHA-256 verified against the release SHA256SUMS). Network allowlist excludes registry.opentofu.org and container registries.

## Implemented (milestones)
1. Foundation — config (fail-closed auth modes), SQLAlchemy models (19 tables), Alembic 0001, audit chain, evidence store. ✔
2. Lab — deterministic seed (22 assets, 15 identities, zones, peers, secrets, certs, backups), simulator, 60+ named faults. ✔
3. Integrations — parsers (Greenbone XML, Nuclei JSONL, cloudfortress-v1), NetBox/GLPI import, scope guard, nft renderer,
   local PKI / secret store / backup / DLP backends, OIDC verifier. ✔ (live tools: see manifest)
4. Control plane — policy engine (60 controls, two-phase), risk model RISK-1.0, inventory, findings lifecycle, events, incidents, exceptions. ✔
5. Remediation — 18 workflows, orchestrator (approvals, idempotency, locking, retry, rollback, escalation, stale-job recovery). ✔
6. UI/CLI — dependency-free UI (15 pages), CLI via API. ✔
7. Validation — 268 tests, 32 scenarios, demo, measurements, browser check, lint/Bandit/pip-audit/secret scan. ✔
8. Evidence — `scripts/evidence.py` resumable pipeline, `scripts/make_report.py`. ✔
9. Documentation — full set under docs/, security/, reports/. ✔
10. Packaging — `scripts/package.py`. See final section below.

## Notable fixes made during the build
* pip-audit: 38 advisory entries in starlette 0.41.3, PyJWT 2.10.1, pytest 8.3.4 → upgraded; suite re-run green.
* Demo exposed stale-state evaluation of finding-store controls → two-phase assessment.
* VUL-02 fired on brand-new findings and on its own meta-findings → 1-day triage window, meta exclusion, not-applicable closure.
* Asset lookup by FQDN missing in report ingestion (generic 500) → fixed; traversal targets now 422 instead of 404.
* Ansible `hardening.yml` role path → `roles_path` in ansible.cfg (syntax-check now passes).

## Exact commands attempted that did not succeed (environment)
* `tofu -chdir=infrastructure/opentofu/aws init -backend=false` → BLOCKED (DNS lookup of registry.opentofu.org fails).
* No `docker compose config/up` possible (no runtime). `nft -c` not possible (nft absent).

## Remaining work / next steps
1. Run `local-core` on a Docker host: pin image digests, `make local-up`, create Keycloak users, run auth tests against the live realm,
   run Alembic + test suite against PostgreSQL (`CF_DATABASE_URL=postgresql+psycopg://…`).
2. `tofu init/validate/plan` with `deploy_enabled=false` on a host that can reach the registry (expect 0 resources).
3. Live adapters: Wazuh agents API, Greenbone GMP, Suricata EVE ingestion, OpenBao KV v2, step-ca, Restic — each replacing a simulated
   or alternative provider behind the existing contracts; record LIVE_LOCAL evidence.
4. Exercise the remaining 7 runbooks end-to-end (currently RB-05, RB-07, RB-09 paths are exercised).
5. Enable CI on a real runner with pinned action SHAs; add hash-locked requirements.
6. Replace synchronous `wait=true` execution with a separate worker process for multi-user use; shared rate limiter.
