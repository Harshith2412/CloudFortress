# CloudFortress

## Product-security track (local proof of concept)

CloudFortress now distinguishes its original infrastructure-control lab (below) from a new,
independently executable product-security track. The product track is a **modular FastAPI application**
with a local SQLite database, not five independently deployed microservices. It includes 21 tenant-scoped
business API operations, membership enforcement, independent request approval, scoped documents/audit,
44 normalized simulated cloud posture checks (a subset derived from AWS-shaped configuration fixtures),
16 approval-gated simulated snapshot remediation types, and real Ed25519 artifact-integrity checks.

Run: `make product-test`, `make product-demo`, `make product-serve`. See
[product-security audit](docs/PRODUCT_SECURITY_AUDIT.md) for observed tests, evidence, scope and gaps.
No AWS, Kubernetes, Keycloak, CI cloud runner or scanner execution is implied by this track.

---

## Original security control lab

Security control and assurance platform for a **simulated** enterprise: discover → assess → prioritize → approve → remediate → verify →
roll back → record evidence → monitor for recurrence. Built and verified in the **simulation** profile (no containers, cloud account or
credentials required). Nothing here was observed on real enterprise systems.

```mermaid
flowchart LR
  U[Operators / analysts / approvers] -->|token| API[CloudFortress API + UI + CLI]
  API --> PE[Policy engine · 60 controls] & RK[Risk model] & ORC[Approval-gated orchestrator · 18 workflows] & EV[Evidence + hash-chained audit]
  SIM[Deterministic simulator] -->|observations| PE
  ORC -->|approved changes| SIM & LAB[Local lab backends: PKI · secrets · backup · DLP · Ansible]
```
Full architecture, zones and trust boundaries: `docs/architecture/architecture.md`.

## Current verified status (see `reports/FINAL_ENGINEERING_REPORT.md` for the evidence run)
| item | result |
|---|---|
| modelled assets | 22 (21 simulated, 1 live-local: the control plane) |
| controls / workflows / scenarios / runbooks | 60 / 18 / 32 (all pass) / 10 |
| automated tests | 268 passed, 0 failed, 0 skipped; 90% line coverage |
| lint · Bandit (medium+) · pip-audit · secret scan | clean |
| browser UI (headless Chromium) | 15 pages, 0 console errors |
| live third-party tools run | Ansible (lab playbook), OpenSSL. Keycloak, Wazuh, Greenbone, Suricata, etc. **not run** |

Evidence classes used everywhere: LIVE_LOCAL · SIMULATED · CONTRACT_TESTED · NOT_RUN · BLOCKED · DEFERRED/ALTERNATIVE.

## Quickstart (simulation)
Prerequisites: Python ≥ 3.11. Optional: Node + Puppeteer/Chromium (UI check), ansible-core.
```bash
make doctor
make bootstrap                 # add PIP_FLAGS=--break-system-packages on externally-managed Pythons; prints passwords once
make sim-up                    # API + UI on http://127.0.0.1:8000/ui/  (loopback only)
# in another shell:
export CF_URL=http://127.0.0.1:8000 CF_USER=admin1 CF_PASSWORD='<from bootstrap>'
make seed && make assess
python3 cli/cloudfortress.py --url $CF_URL findings
```
Self-contained checks (each builds its own isolated instance): `make test`, `make scenarios`, `make demo`, `make evidence`.
Expected `make demo` tail: `{"open_findings_before": 3, "open_findings_after": 1, "ok": true}`.

Operator accounts: admin1, analyst1, analyst-fin (Finance only), operator1, operator-eng (Engineering only), approver1, approver2,
auditor1, svc-collector. Roles are enforced by the API; the CLI and UI cannot bypass them.

## Profiles
`simulation` (verified) · `local-core` Compose with PostgreSQL + Keycloak (NOT_RUN) · `local-extended` + Prometheus/Grafana (NOT_RUN) ·
`cloud-ready` OpenTofu, `deploy_enabled=false` by default (validate BLOCKED). Details: `docs/deployment/profiles.md`.

## Documentation map
Architecture & ADRs `docs/architecture/`, `docs/adr/` · Threat model `docs/security/threat-model.md` · Controls
`security/controls/CONTROL_CATALOG.md` · Workflows `docs/operations/workflows.md` · Integrations `docs/integrations.md` ·
Operations `docs/operations/operations-guide.md` · Testing `docs/testing.md` · API `docs/api/` · Cloud `docs/deployment/cloud-migration.md` ·
Developer `docs/developer-guide.md` · Portfolio `docs/portfolio-guide.md` · Status `docs/status-matrix.md`, `docs/traceability.csv` ·
Troubleshooting `docs/troubleshooting/troubleshooting.md` · Build state `BUILD_STATE.md`.

## Teardown
`make teardown` removes only this project's runtime state (keeps `evidence/runs`). `make local-down` for Compose.
