# CloudFortress architecture

CloudFortress is a centralized security control and assurance plane for a **fictional** enterprise ("Northwind Fabrication": Engineering,
IT-Security, Finance, HR, Operations). It runs the lifecycle discover → assess → prioritize → approve → remediate → verify → roll back →
record evidence → monitor for recurrence. Rendered SVGs of every diagram are in `docs/architecture/diagrams/` (rendered with mermaid-cli
in the build environment, so the sources are known to parse).

## 1. Components and control/telemetry flows
```mermaid
flowchart TB
  subgraph Users["People (fictional)"]
    ADM[Administrators] --- ANA[Analysts] --- OPR[Operators] --- APR[Approvers] --- AUD[Auditors]
  end
  subgraph IdZT["Identity & access layer"]
    KC["Keycloak realm (OIDC, local-core)<br/>Sim login (simulation only)"]
    WG["WireGuard peers (simulated)"]
  end
  subgraph CP["CloudFortress control plane (mgmt zone)"]
    API["FastAPI API + RBAC/dept scope"]
    PE["Policy engine (60 controls)"]
    RK["Risk model RISK-1.0"]
    ORC["Orchestrator: plan → approve → execute → verify → rollback"]
    EVD["Evidence store (SHA-256) + hash-chained audit"]
    DB[("SQLite (verified) / PostgreSQL (NOT_RUN)")]
    UI["Browser UI + CLI (via API only)"]
  end
  subgraph Prov["Providers"]
    SIM["Deterministic simulator (SIMULATED)"]
    LL["Local lab backends: PKI, secret store, backup, DLP scan, Ansible lab playbook (LIVE_LOCAL)"]
    ADP["Parsers: Greenbone XML, Nuclei JSONL, NetBox, GLPI (CONTRACT_TESTED)"]
  end
  Users -->|"HTTPS / bearer token"| UI --> API
  KC -.->|"JWKS: issuer, aud, sig, exp"| API
  API --> PE & RK & ORC & EVD
  PE & RK & ORC & EVD --> DB
  SIM -->|"observations"| PE
  ORC -->|"approved changes only"| SIM & LL
  ADP -->|"normalized findings (scope-checked)"| API
```

* **Telemetry path (inbound to the control plane):** providers → observations → policy engine; scanner reports → normalizer (scope-checked)
  → findings; events → `/api/v1/events` (service role) → dedup/detections → incidents.
* **Control path (outbound from the control plane):** only the orchestrator applies changes, only for an approved plan (exact version+hash)
  or a pre-approved low-risk workflow, and only to lab providers. The host firewall, host packages and non-lab systems are never touched.
* The control plane is the only **LIVE_LOCAL** asset in the 22-asset inventory (`cf-control-plane`); the other 21 are simulated records.

## 2. Network zones and trust boundaries
```mermaid
flowchart LR
  INET(("Internet<br/>(never scanned)")) -. "deny all inbound" .-> DMZ
  subgraph DMZ["dmz 10.70/16"]
    VPNGW[net-vpn-gw]
  end
  subgraph VPN["vpn 10.40.0/24"]
    PEERS[scoped peers]
  end
  subgraph USER["user 10.10/16"]
    WS[workstations]
  end
  subgraph APP["app 10.20/16"]
    APIS[internal APIs / servers]
  end
  subgraph DBZ["db 10.30/16"]
    DBS[(databases)]
  end
  subgraph MGMT["mgmt 10.50/16 — trust boundary: admin plane"]
    CPL[cf-control-plane] --- IDP[idp-01] --- BAS[sec-bastion-01] --- SIEM[sec-siem-01]
  end
  subgraph ASSESS["assess 10.60/16 — isolated"]
    SCN[assess-scanner-01]
  end
  USER -- "R1 443" --> APP
  VPN -- "R5 443" --> APP
  APP -- "R2 5432" --> DBZ
  MGMT -- "R3 22 / R4 9100" --> USER & APP & DBZ
  APP -- "R6 3128 proxy" --> EGR[egress-proxy]
  ASSESS -. "allowlisted lab targets only; no path to mgmt (NET-09)" .-> APP
```

Default deny, first match wins (`security/policies/zone-policy.yaml`). Trust boundaries: (1) internet ↔ dmz; (2) user/vpn ↔ app;
(3) app ↔ db; (4) everything ↔ mgmt (admin plane: control plane, IdP, bastion, SIEM); (5) assess zone, which may reach only
allowlisted lab targets and never mgmt (NET-09). A VPN does **not** establish trust by itself: VPN peers reach only app:443 and every API
call still needs a verified token, server-side role checks and department scoping.

## 3. Authentication and authorization
* `simulation` profile: `POST /auth/login` checks scrypt-hashed passwords of locally bootstrapped operators and issues 1-hour HS256 tokens
  signed with a per-install random key. Settings validation **refuses** this mode in any other profile (fail closed).
* `local-core`: RS256/ES256 tokens verified against the Keycloak realm JWKS — issuer, audience, signature, `exp`/`iat` required; roles from
  `realm_access.roles`; departments from a mapped claim. Contract-tested only (Keycloak not run).
* Roles: admin, analyst, operator, approver, auditor, service. Permission matrix: `backend/app/auth/core.py:PERMISSIONS`. Out-of-scope
  objects return 404 (no existence leak). Separation of duties: plan author ≠ approver; approver ≠ executor; exception requester ≠ approver.

## 4. Remediation sequence
```mermaid
sequenceDiagram
  autonumber
  actor OP as Operator
  actor AP as Approver
  participant API
  participant ORC as Orchestrator
  participant PE as Policy engine
  participant ENV as Provider (sim / lab)
  participant EV as Evidence + audit
  OP->>API: POST /plans (workflow, target, params)
  API->>ORC: prerequisites + dry-run → plan v1, plan_hash
  AP->>API: POST /plans/{id}/approvals (version, hash)
  API->>ORC: author≠approver, unexpired, hash matches
  OP->>API: POST /plans/{id}/execute (Idempotency-Key)
  ORC->>ORC: lock target, revalidate hash vs current state
  ORC->>ENV: snapshot, apply (≤3 attempts on transient errors)
  ORC->>PE: independent re-check of verify_controls
  alt postcondition passes
    ORC->>EV: evidence (hash) + change-log + audit
  else fails and reversible
    ORC->>ENV: rollback to snapshot, re-check equals before
    ORC->>EV: RollbackRecord(rolled_back)
  else irreversible or rollback fails
    ORC->>EV: needs_attention + incident, dependent actions halted
  end
```

## 5. Data model
```mermaid
erDiagram
  ASSET ||--o{ FINDING : "affects"
  IDENTITY ||--o{ ACCESS_GRANT : "holds"
  SECURITY_CONTROL ||--o{ CONTROL_EVALUATION : "evaluated as"
  CONTROL_EVALUATION }o--|| EVIDENCE : "references"
  FINDING ||--o{ RISK_ASSESSMENT : "scored by"
  POLICY_EXCEPTION }o--|| SECURITY_CONTROL : "scopes"
  REMEDIATION_PLAN ||--o{ APPROVAL : "approved (version+hash)"
  REMEDIATION_PLAN ||--o{ JOB : "executed as"
  JOB ||--o{ JOB_STEP : "steps"
  JOB ||--o{ ROLLBACK_RECORD : "rollback"
  INCIDENT ||--o{ REMEDIATION_PLAN : "linked"
  EVENT }o--o| INCIDENT : "triggers"
  AUDIT_EVENT }o--o{ JOB : "records"
```

Tables are created by Alembic revision `0001` (tested: upgrade → schema equals models → `alembic check` → downgrade). Key constraints:
CHECK constraints on evaluation/finding/exception status and asset criticality; unique finding fingerprint, job idempotency key, asset
external ID, audit hash. Jobs use SQLAlchemy optimistic version counters; simulator state uses a revision check on save.

**Lifecycles.** Finding: open → in_remediation → closed (only by independent reassessment) → reopened on recurrence; excepted while an
approved exception is active. Plan: pending_approval → approved → queued → running → executed | rolled_back | needs_attention | failed |
rejected | stale | expired. Incident: triage → open → contained → recovered → closed (closure requires every linked plan executed with a
verified job). Exception: pending → active → expired | rejected | revoked.

**Retention and deletion (lab policy).** Evidence files and audit events are append-only at the application layer and retained for the
life of the lab instance; `make teardown` deletes runtime state (DB, lab runtime, evidence store) but keeps recorded `evidence/runs`.
There is no row-deletion API. Secrets are never written to evidence, logs or the DB (enforced by redaction + SEC-04 + tests).

## 6. Deployment profiles and sizing
| profile | what runs | verified here | resources (estimate) |
|---|---|---|---|
| simulation | API+UI (uvicorn), SQLite, simulator, local PKI/secret store/backup/DLP | **yes** | measured: peak RSS 103 MiB, 3.9 MB runtime data after seed + 30 assessments (1 vCPU host) |
| local-core | + PostgreSQL, Keycloak (Compose) | no (no container runtime) | 2 vCPU, ~3 GiB RAM |
| local-extended | + Prometheus, Grafana; heavy tools (Wazuh, Greenbone) on separate Linux VMs | no | 8+ GiB RAM, separate VMs |
| cloud-ready | OpenTofu single VM + cloud-init, `deploy_enabled=false` by default | fmt only; validate BLOCKED | t3.small (cost: see cloud guide) |

ARM64: the Python stack is architecture-neutral; Keycloak/PostgreSQL/Prometheus/Grafana publish multi-arch images. Greenbone and Wazuh
manager should run on an x86_64 Linux VM. No Windows/AD lab is provided; PowerShell is intentionally not used.

## 7. Failure modes
| failure | behaviour |
|---|---|
| observation source unavailable | controls return `unknown`; coverage denominator includes unknown, so coverage drops |
| evaluator exception | result `unknown` with error type; never `pass` |
| connector timeout | bounded retry (3 attempts, backoff); then job `failed` with no state change |
| postcondition fails | rollback to snapshot and re-check; or `needs_attention` + incident for irreversible actions |
| worker crash mid-job | `recover_stale` marks `running` jobs `needs_attention`; they are never blindly re-run |
| plan changed/target drifted after approval | execution rejected (`stale`); re-approval needed |
| evidence tampered | hash mismatch on verify; OPS-03 fails |
| audit row edited | chain verification reports the first broken sequence number |

## 8. Design trade-offs
SQLite for verification vs PostgreSQL for deployment (portable migrations, but Postgres untested); synchronous in-request execution
(`wait=true`) for the demo alongside a DB-backed queue (`/worker/run`); a dependency-free UI instead of React (no build chain, strict
CSP, smaller attack surface; less componentisation); simulator-first design so the same API, policy engine and orchestrator code paths run
in every profile, with providers behind explicit adapters.
