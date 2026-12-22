# Status matrix

Generated from evidence run `evidence/runs/20261222T161258Z`. Full row-level traceability: `docs/traceability.csv`.

## Requirements

| id | requirement | class | status |
|---|---|---|---|
| R-ARCH-01 | Modular control plane with API/DB/worker/policy engine | SIMULATED | met |
| R-ARCH-02 | Trust boundaries, zones, data flows diagrammed | n/a | met |
| R-ARCH-03 | Four deployment profiles | SIMULATED | partial |
| R-INV-01 | >=20 assets with stable IDs, owners, criticality, zone, runtime class | SIMULATED | met |
| R-INV-02 | Import/dedup/reconcile NetBox (authoritative) + GLPI | CONTRACT_TESTED | met |
| R-IAM-01 | Identity assurance (dormant, unauthorized, privilege drift, service hygiene) | SIMULATED | met |
| R-FND-01 | Versioned finding schema, fingerprint dedup, source evidence, history | CONTRACT_TESTED | met |
| R-RISK-01 | Explainable risk model; unknowns stay unknown; audit of components | SIMULATED | met |
| R-POL-01 | Declarative versioned controls; pass/fail/unknown/n.a./exception; never unknown→pass | SIMULATED | met |
| R-POL-02 | >=50 executable controls with positive/negative tests | SIMULATED | met |
| R-WF-01 | >=15 stateful workflows with dry-run, approval, verify, rollback/escalation | SIMULATED / LIVE_LOCAL | met |
| R-WF-02 | Separation of duties, plan version/hash binding, expiry, idempotency, locking | SIMULATED | met |
| R-WF-03 | Bounded retry, rollback with re-check, escalation for irreversible | SIMULATED | met |
| R-EVT-01 | Normalized events, dedup, out-of-order, invalid records, no secrets | SIMULATED | met |
| R-INC-01 | Incident lifecycle with closure verification | SIMULATED | met |
| R-INC-02 | >=10 runbooks | n/a | met |
| R-CMP-01 | Compliance mapping export (IDs only, no certification claim) | SIMULATED | met |
| R-BKP-01 | Backup + isolated restore with checksum/record verification and timing | LIVE_LOCAL | met |
| R-SEC-01 | OIDC verification (iss/aud/sig/exp), server-side RBAC + dept scope | CONTRACT_TESTED (OIDC) / LIVE_LOCAL (API) | met |
| R-SEC-02 | Input validation, SSRF/scope, traversal, XXE, safe subprocess | LIVE_LOCAL | met |
| R-SEC-03 | Headers, rate limits, CORS, no verbose errors | LIVE_LOCAL | met |
| R-SEC-04 | Tamper-evident audit + evidence hashes; secret redaction | LIVE_LOCAL | met |
| R-UI-01 | Authenticated accessible UI with profile badge, no fabricated data | LIVE_LOCAL | met |
| R-CLI-01 | CLI through API with backend role enforcement | LIVE_LOCAL | met |
| R-TEST-01 | >=100 automated tests with real outcomes | mixed | met |
| R-TEST-02 | >=85% core logic coverage, measured | n/a | met |
| R-TEST-03 | CI with lint, tests, audits, scans | NOT_RUN | partial |
| R-SCN-01 | >=25 reproducible scenarios | SIMULATED / LIVE_LOCAL | met |
| R-MET-01 | Repeatable measurements with raw values | LIVE_LOCAL | met |
| R-INT-01 | Live integrations of named tools (Keycloak, Wazuh, Greenbone, Suricata, ...) | NOT_RUN / SIMULATED | not met (environment) |
| R-INT-02 | Integration manifest with honest status for every requested tool | n/a | met |
| R-DB-01 | PostgreSQL validation | NOT_RUN | not met (environment) |
| R-IAC-01 | OpenTofu/cloud-init/Ansible templates, offline validation | BLOCKED / LIVE_LOCAL | partial |
| R-EVD-01 | Timestamped evidence run with metadata, logs, hashes | mixed | met |
| R-DOC-01 | Required documentation set | n/a | met |
| R-PKG-01 | ZIP with manifest, checksums, extraction smoke test | LIVE_LOCAL | see final response |

## Scenarios

| id | title | class | outcome |
|---|---|---|---|
| SC-01 | Duplicate inventory ingestion reconciles the same asset | SIMULATED | pass |
| SC-02 | Unowned asset detected | SIMULATED | pass |
| SC-03 | Unauthorized user detected and disabled | SIMULATED | pass |
| SC-04 | Privilege drift detected and corrected | SIMULATED | pass |
| SC-05 | Expired access grant rejected | SIMULATED | pass |
| SC-06 | Dormant identity reported | SIMULATED | pass |
| SC-07 | Invalid, expired or wrongly scoped token denied | LIVE_LOCAL | pass |
| SC-08 | Cross-department API access denied | LIVE_LOCAL | pass |
| SC-09 | Non-approver cannot approve a change | LIVE_LOCAL | pass |
| SC-10 | Operator cannot bypass approval through direct API | LIVE_LOCAL | pass |
| SC-11 | Approval invalidated by changed plan | SIMULATED | pass |
| SC-12 | Network policy blocks unauthorized test connectivity | SIMULATED | pass |
| SC-13 | Network configuration drift restored | SIMULATED | pass |
| SC-14 | Revoked test peer loses simulated access | SIMULATED | pass |
| SC-15 | Missing endpoint heartbeat produces alert | SIMULATED | pass |
| SC-16 | Test endpoint quarantine and release verified | SIMULATED | pass |
| SC-17 | Approved vulnerability report ingested and deduplicated | SIMULATED | pass |
| SC-18 | Missing exploitability data retained as unknown | SIMULATED | pass |
| SC-19 | Risk priority changes with documented asset criticality | SIMULATED | pass |
| SC-20 | Overdue remediation appears in SLA queue | SIMULATED | pass |
| SC-21 | Finding reopens when failed verification recurs | SIMULATED | pass |
| SC-22 | Certificate expiry detected and renewal validated | LIVE_LOCAL | pass |
| SC-23 | Secret rotation completes without leaking secret values | LIVE_LOCAL | pass |
| SC-24 | Synthetic sensitive-data canary produces evidence | LIVE_LOCAL | pass |
| SC-25 | Configuration hardening drift detected and remediated | SIMULATED | pass |
| SC-26 | Backup restored and contents verified | LIVE_LOCAL | pass |
| SC-27 | Connector timeout handled with bounded retry | SIMULATED | pass |
| SC-28 | Duplicate job submission does not repeat change | SIMULATED | pass |
| SC-29 | Injected postcondition failure triggers rollback and re-check | SIMULATED | pass |
| SC-30 | Out-of-scope assessment target rejected | LIVE_LOCAL | pass |
| SC-31 | Evidence hash mismatch detected | LIVE_LOCAL | pass |
| SC-32 | Unknown/unavailable control source never reported as pass | SIMULATED | pass |

## Tools

| tool | status |
|---|---|
| Keycloak | CONTRACT_TESTED |
| FreeIPA | DEFERRED |
| Samba AD | DEFERRED |
| JumpServer | DEFERRED |
| OPNsense | SIMULATED |
| nftables | CONTRACT_TESTED |
| WireGuard | SIMULATED |
| Headscale | DEFERRED |
| Wazuh | SIMULATED |
| osquery | SIMULATED |
| Suricata | SIMULATED |
| Zeek | DEFERRED |
| Wireshark/tshark | DEFERRED |
| NetBox | CONTRACT_TESTED |
| GLPI | CONTRACT_TESTED |
| Greenbone/OpenVAS | CONTRACT_TESTED |
| Nuclei | CONTRACT_TESTED |
| OpenSCAP | DEFERRED |
| Lynis | DEFERRED |
| Ansible | LIVE_LOCAL |
| OpenBao | ALTERNATIVE |
| step-ca | ALTERNATIVE |
| OpenSSL | LIVE_LOCAL |
| OpenDLP | ALTERNATIVE |
| YARA | DEFERRED |
| Metasploit Framework | DEFERRED |
| sqlmap | DEFERRED |
| CISO Assistant Community | NOT_RUN |
| DefectDojo | DEFERRED |
| Restic | ALTERNATIVE |
| BorgBackup | DEFERRED |
| Prometheus | NOT_RUN |
| Grafana | NOT_RUN |
| OpenTofu | BLOCKED |
| Docker/Compose | NOT_RUN |
| PostgreSQL | NOT_RUN |

## Runbooks executed

RB-05 (heartbeat loss → incident → restore-monitoring-agent → verified closure: `test_heartbeat_loss_opens_incident_and_lifecycle`, SC-15); RB-07 (failed change escalation: `test_irreversible_failure_escalates`, demo failure path); RB-09 (canary → secret_exposure event: SC-24). The other 7 runbooks are documented, not exercised end-to-end.
