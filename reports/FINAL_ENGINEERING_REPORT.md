# CloudFortress — Final Engineering Report

Evidence run: `evidence/runs/20261222T161258Z` · working-tree SHA-256 `1f75279e87f3e222…` · host Linux-6.18.44-fc-v4990-x86_64-with-glibc2.39, 1 CPU · profile **simulation**.

> All environment observations below come from the deterministic simulator (SIMULATED) unless marked LIVE_LOCAL (real local process/files)
> or CONTRACT_TESTED (fixtures). Nothing here was observed on a real enterprise, a cloud account, or any non-lab system.

## 1. Summary of achieved counts vs targets

| item | target | achieved | verification | evidence |
|---|---|---|---|---|
| modelled assets | ≥20 | 22 (21 simulated, 1 live-local) | SIMULATED | `lab/seed/enterprise.json` |
| executable controls | ≥50 | 60 | positive+negative test per control | `security/controls/CONTROL_CATALOG.md` |
| remediation workflows | ≥15 | 18 | each executed via API with approval + independent verification | `docs/operations/workflows.md` |
| scenarios | ≥25 | 32 defined, 32 pass / 0 fail / 0 skipped | per-scenario class | `evidence/runs/20261222T161258Z/scenarios/` |
| automated tests | ≥100 | 268 run: 268 passed, 0 failed, 0 skipped | JUnit | `evidence/runs/20261222T161258Z/tests/junit.xml` |
| coverage | ≥85% core | 90.1% overall; 88.8% over core business-logic modules | pytest-cov | `evidence/runs/20261222T161258Z/tests/coverage.json` |
| runbooks | ≥10 | 10 | documentation; RB-05 and RB-07 paths executed in tests/scenarios | `security/runbooks/` |

Test-count note: 121 of the test cases are catalog-driven per-control checks (60 positive, 60 negative, 1 integrity).

## 2. Verified capabilities

* End-to-end demo (`evidence/runs/20261222T161258Z/demo/`): misconfiguration injected → NET-01 fails → P1 finding → triage → plan (dry run) → operator approval attempt rejected (HTTP 403) → approver approval → execution → independent re-check → findings closed by reassessment → evidence hash verified → report. Open findings 3 → 1 (the remaining one is the intentionally seeded dormant account).
* Forced failure: postcondition failure injected → job `rolled_back`, rollback outcome `rolled_back`, follow-up assessment shows the drift still present (state returned to before-state).
* Browser UI (LIVE_LOCAL, headless Chromium against uvicorn): 15 pages, 0 console/page errors, badge text: "PROFILE: SIMULATION — results are SIMULATED". Screenshots: `evidence/runs/20261222T161258Z/ui/`.
* Real local operations (LIVE_LOCAL): lab CA issuance/renewal + `openssl verify`, encrypted secret rotation, encrypted backup/restore, canary file scan, Ansible lab playbook (check/diff → apply → idempotent re-check → unsafe-root guard), SQLite control-plane backup with row-count verification.

![controls](figures/controls_before_after.svg)

## 3. Measured results (this host only; small synthetic workload)

Method and raw values: `evidence/runs/20261222T161258Z/metrics/metrics.json`, `resource_usage.json`. Not a production benchmark.

| metric | value |
|---|---|
| assessment run (inventory sync + 298 evaluations + evidence write) | 106.6 ms (p95 157.5 ms, n=20) |
| derived assessment throughput | 2795.2 evaluations/s |
| observation → alert (monitor run after simulated heartbeat loss) | 5.1 ms (p95 12.1 ms, n=5) |
| approved change → verified (execute incl. re-check and evidence) | 22.0 ms (p95 82.0 ms, n=10) |
| rollback outcomes under injected postcondition failure | 5/5 rolled back |
| lab dataset restore (500 records, decrypt+extract+verify) | 0.8 ms (p95 1.1 ms, n=10) |
| control-plane DB backup+restore with row-count check | 3.7 ms, verified=True |
| HTTP GET /health over loopback (uvicorn, n=50) | median 1.34 ms, p95 2.49 ms |
| HTTP GET /assets?limit=50 over loopback (uvicorn, n=50) | median 3.63 ms, p95 4.22 ms |
| HTTP GET /findings?limit=50 over loopback (uvicorn, n=50) | median 3.03 ms, p95 3.27 ms |
| HTTP GET /status over loopback (uvicorn, n=50) | median 9.00 ms, p95 10.19 ms |
| uvicorn peak RSS after seed + 30 assessments | 103.3 MiB; runtime data 3.9 MB |

![latency](figures/http_latency.svg)

## 4. Checks executed (exit codes)

| step | exit | status | seconds | log |
|---|---|---|---|---|
| lint | 0 | ok | 0.0 | `evidence/runs/20261222T161258Z/logs/lint.log` |
| secret_scan | 0 | ok | 0.1 | `evidence/runs/20261222T161258Z/logs/secret_scan.log` |
| bandit | 0 | ok | 0.8 | `evidence/runs/20261222T161258Z/logs/bandit.log` |
| bandit_gate | 0 | ok | 0.8 | `evidence/runs/20261222T161258Z/logs/bandit_gate.log` |
| pip_audit | 0 | ok | 9.8 | `evidence/runs/20261222T161258Z/logs/pip_audit.log` |
| tests | 0 | ok | 95.6 | `evidence/runs/20261222T161258Z/logs/tests.log` |
| scenarios | 0 | ok | 29.2 | `evidence/runs/20261222T161258Z/logs/scenarios.log` |
| demo | 0 | ok | 2.5 | `evidence/runs/20261222T161258Z/logs/demo.log` |
| measure | 0 | ok | 9.0 | `evidence/runs/20261222T161258Z/logs/measure.log` |
| resources | 0 | ok | 6.4 | `evidence/runs/20261222T161258Z/logs/resources.log` |
| ui | 0 | ok | 5.1 | `evidence/runs/20261222T161258Z/logs/ui.log` |
| compliance | 0 | ok | 1.9 | `evidence/runs/20261222T161258Z/logs/compliance.log` |
| openapi | 0 | ok | 1.0 | `evidence/runs/20261222T161258Z/logs/openapi.log` |

Additional recorded artifacts: Ansible logs `evidence/runs/20261222T161258Z/ansible/`, OpenTofu fmt/init logs `evidence/runs/20261222T161258Z/iac/` (init BLOCKED: registry unreachable).

## 5. Integration status

Counts by status: {'CONTRACT_TESTED': 6, 'DEFERRED': 13, 'SIMULATED': 5, 'LIVE_LOCAL': 2, 'ALTERNATIVE': 4, 'NOT_RUN': 5, 'BLOCKED': 1}.

| tool | status | limitation |
|---|---|---|
| Keycloak | CONTRACT_TESTED | RS256/JWKS verification tested with locally generated keys; no Keycloak server was run (no container runtime). Realm export provided at infrastructure/compose/keycloak/realm-cloudfortress.json (NOT_RUN; JSON validated by parser only). |
| FreeIPA | DEFERRED | No adapter; requires a Linux VM. |
| Samba AD | DEFERRED | No adapter; Windows/AD lab not available. |
| JumpServer | DEFERRED | Privileged access modelled via grants with approval+expiry (IAM-05). |
| OPNsense | SIMULATED | Zone policy enforced in simulator; no appliance adapter. |
| nftables | CONTRACT_TESTED | Ruleset rendered from zone policy and structurally tested; `nft -c` not available; never applied to host. |
| WireGuard | SIMULATED | Peers, scope, expiry and revocation simulated. |
| Headscale | DEFERRED |  |
| Wazuh | SIMULATED | Agent heartbeat/inventory simulated; no manager API adapter run. |
| osquery | SIMULATED |  |
| Suricata | SIMULATED | Sensor freshness + IDS events via synthetic event ingestion. |
| Zeek | DEFERRED |  |
| Wireshark/tshark | DEFERRED | tshark not installed; no captures generated. |
| NetBox | CONTRACT_TESTED |  |
| GLPI | CONTRACT_TESTED |  |
| Greenbone/OpenVAS | CONTRACT_TESTED | Parser tested on fixture subset of GMP report XML; simulator emits same format. No scanner run. |
| Nuclei | CONTRACT_TESTED |  |
| OpenSCAP | DEFERRED | Host hardening controls evaluated from simulated observations. |
| Lynis | DEFERRED |  |
| Ansible | LIVE_LOCAL | lab-file-permissions.yml executed for real against a temporary lab directory (check+diff, apply, idempotent re-check, unsafe-root guard). hardening.yml syntax-checked only; never run against hosts. |
| OpenBao | ALTERNATIVE | OpenBao not run; migration note in docs/integrations.md. |
| step-ca | ALTERNATIVE |  |
| OpenSSL | LIVE_LOCAL |  |
| OpenDLP | ALTERNATIVE | OpenDLP is unmaintained; replaced by bounded canary scanner. |
| YARA | DEFERRED | yara not installed; regex canary rules used instead. |
| Metasploit Framework | DEFERRED | Intentionally not integrated; exploitation disabled by design. |
| sqlmap | DEFERRED | Intentionally not integrated; APP-04 validated via benign input probes. |
| CISO Assistant Community | NOT_RUN | Export produced; import into CISO Assistant not verified. |
| DefectDojo | DEFERRED | Native finding lifecycle implemented in control plane. |
| Restic | ALTERNATIVE |  |
| BorgBackup | DEFERRED |  |
| Prometheus | NOT_RUN |  |
| Grafana | NOT_RUN |  |
| OpenTofu | BLOCKED | tofu fmt -check passed; init/validate/plan BLOCKED because registry.opentofu.org is not reachable from the build host. deploy_enabled defaults to false. Never applied. |
| Docker/Compose | NOT_RUN | No container runtime in build environment; YAML parsed only. Image digests not resolved. |
| PostgreSQL | NOT_RUN | All verification used SQLite. PostgreSQL path (psycopg driver, Alembic migration) is untested. |

## 6. Threats and limitations

* Threat model with test linkage: `docs/security/threat-model.md` (20 threats). Residual: audit chain is tamper-evident, not immutable; OIDC verified only with locally generated keys; regex-based redaction; per-process rate limiting.
* No live security tool (Keycloak, Wazuh, Greenbone, Suricata, OpenSCAP, OpenBao, step-ca, Restic, Prometheus, Grafana) was run; no container runtime.
* PostgreSQL is untested; all DB verification used SQLite.
* OpenTofu validate/plan blocked; CI workflow never executed; image digests not pinned.
* Risk weights are a documented, uncalibrated model; EPSS/KEV values in fixtures are synthetic and labelled as such.
* The simulator models behaviours, not real systems; scenario outcomes demonstrate control-plane logic, not detection efficacy in a real network.

## 7. Remaining work

See `BUILD_STATE.md` (remaining work) and `docs/status-matrix.md`.

## 8. Reproduction

```bash
make doctor
PIP_FLAGS=--break-system-packages make bootstrap   # flags only needed on externally-managed Pythons
make test && make scenarios && make demo
make evidence          # full pipeline → evidence/runs/<UTC>/
python3 scripts/make_report.py
```
