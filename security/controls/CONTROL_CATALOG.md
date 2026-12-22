# Control catalog (v2026.12.1)

Generated from `security/controls/catalog.yaml` (sha256 `a0154a8a80f000d3…`).
Framework columns list **identifiers only** (NIST CSF 2.0 subcategories, SP 800-53 Rev. 5 controls) as a mapping aid; no framework text is
reproduced and no compliance certification is implied.

| ID | Control | Target | Severity | Evidence | Expected | Remediation workflow | CSF 2.0 | 800-53r5 | Tests (subject / fault) |
|---|---|---|---|---|---|---|---|---|---|
| IAM-01 | Active user has an approved identity and owner | identity | high | directory identity record | approved=true; service identities have an owner | disable-identity | PR.AA-01 | AC-2 | `u.temp-contractor` / `identity_unapproved` |
| IAM-02 | Disabled users cannot obtain new sessions | identity | high | IdP session list | disabled identities hold 0 sessions | revoke-identity-sessions | PR.AA-05 | AC-2(3) | `u.former` / `disabled_user_session` |
| IAM-03 | Privileged accounts have required MFA policy | identity | critical | IdP authenticator policy | admin identities have mfa=true | — | PR.AA-03 | IA-2(1) | `it-admin-01` / `admin_mfa_off` |
| IAM-04 | Group membership matches department baseline | identity | medium | group membership export | groups match department baseline | remove-privileged-membership | PR.AA-05 | AC-2, AC-6 | `u.jo` / `group_drift` |
| IAM-05 | Privileged access grant has valid approval and expiry | grant | high | grant register | approval_ref set and 0 < expiry <= 90 days | revoke-identity-sessions | PR.AA-05 | AC-2(2), AC-6(5) | `GRT-002` / `grant_expired` |
| IAM-06 | Dormant accounts are identified | identity | medium | last-login telemetry | human identities logged in within 30 days | disable-identity | PR.AA-01 | AC-2(3) | `u.lin` / `make_dormant` |
| IAM-07 | Service account has owner and scoped access | identity | high | service identity register | owner set; scopes subset of allowed scopes | — | PR.AA-05 | AC-6, IA-9 | `svc-ci` / `service_scope_creep` |
| IAM-08 | No unauthorized administrator membership | group | critical | domain-admins membership | members subset of approved administrators | remove-privileged-membership | PR.AA-05 | AC-6(7) | `group:domain-admins` / `unauthorized_admin` |
| IAM-09 | Offboarding revokes applicable sessions and grants | identity | high | IdP sessions, grants, VPN peers | disabled identities hold no sessions, grants or active peers | revoke-identity-sessions | PR.AA-01 | PS-4 | `u.former` / `offboard_leftover_grant` |
| IAM-10 | Administrative changes are audited | environment | high | audit configuration and chain verification | admin auditing on and audit chain verifies | — | DE.CM-03 | AU-2, AU-9 | `environment` / `admin_audit_off` |
| NET-01 | User and database zones are separated | environment | critical | effective zone policy | user->db:5432 denied | restore-firewall-policy | PR.IR-01 | SC-7 | `environment` / `user_to_db_allow` |
| NET-02 | Management interfaces restricted to admin zone | environment | critical | effective zone policy | user->mgmt:22/443 denied | restore-firewall-policy | PR.IR-01 | SC-7, AC-17 | `environment` / `user_to_mgmt_allow` |
| NET-03 | Unapproved inbound paths denied | environment | high | effective zone policy | internet->internal on admin/service ports denied | restore-firewall-policy | PR.IR-01 | SC-7(5) | `environment` / `inbound_allow` |
| NET-04 | Unauthorized outbound path detected or denied | environment | high | effective zone policy | app->internet denied (egress via proxy only) | restore-firewall-policy | PR.IR-01 | SC-7(5) | `environment` / `outbound_allow` |
| NET-05 | Internal API access restricted to approved clients | asset (api) | high | API access logs | observed clients subset of approved clients | — | PR.AA-05 | AC-4 | `fin-ledger-api` / `api_unapproved_client` |
| NET-06 | VPN peer scope matches policy | peer | high | WireGuard peer config | allowed_ips subset of policy scope | — | PR.AA-05 | AC-17 | `PEER-ada` / `peer_scope_wide` |
| NET-07 | Expired/revoked VPN peer loses access | peer | high | WireGuard peer config and handshake | expired or revoked peers have no access | remove-expired-vpn-peer | PR.AA-05 | AC-17, AC-2(3) | `PEER-old` / `peer_expired_active` |
| NET-08 | Firewall configuration drift identified | environment | high | rule set hash vs baseline | effective rules hash equals baseline | restore-firewall-policy | DE.CM-01 | CM-3, CM-6 | `environment` / `rule_drift` |
| NET-09 | Assessment zone isolated from management network | environment | high | effective zone policy | assess->mgmt denied | restore-firewall-policy | PR.IR-01 | SC-7 | `environment` / `assess_to_mgmt_allow` |
| NET-10 | Network sensor is reporting within freshness threshold | environment | medium | IDS sensor heartbeat | last report <= 300s | — | DE.CM-01 | SI-4 | `environment` / `sensor_stale` |
| END-01 | Supported asset OS/version inventoried | asset (workstation, server, database) | medium | inventory OS fields | OS recorded and vendor-supported | — | ID.AM-02 | CM-8, SA-22 | `eng-ws-02` / `os_unsupported` |
| END-02 | Endpoint monitoring agent heartbeat is current | asset (workstation, server, database) | high | EDR/agent heartbeat | heartbeat age <= 300s | restore-monitoring-agent | DE.CM-09 | SI-4 | `eng-ws-01` / `agent_stopped` |
| END-03 | Required security package/version present | asset (workstation, server, database) | medium | package inventory | auditd installed | — | PR.PS-01 | CM-7 | `hr-db-01` / `auditd_missing` |
| END-04 | Unapproved listening service identified | asset (workstation, server, database, api, service) | high | listening socket inventory | listeners subset of approved listeners | close-unapproved-listener | DE.CM-09 | CM-7 | `eng-ws-01` / `rogue_listener` |
| END-05 | Remote administrative access meets policy | asset (workstation, server, database) | high | sshd effective config | no password auth, no root login, admin from mgmt zone | — | PR.AA-05 | AC-17 | `ops-scada-gw` / `ssh_root_login` |
| END-06 | Privileged local group matches baseline | asset (workstation, server, database) | high | local group export | local admins equal approved list | — | PR.AA-05 | AC-6 | `eng-build-01` / `local_admin_drift` |
| END-07 | Required host auditing enabled | asset (workstation, server, database) | medium | auditd status | auditing enabled | — | DE.CM-09 | AU-12 | `hr-db-01` / `auditing_off` |
| END-08 | Sensitive configuration file permissions match policy | asset (workstation, server, database) | medium | file mode observations | modes equal approved modes | restore-file-permissions | PR.DS-01 | AC-3 | `eng-build-01` / `file_perm_drift` |
| END-09 | Critical package updates are tracked | asset (workstation, server, database) | high | package inventory | tracked and openssl >= 3.0.14 | remediate-outdated-package | ID.RA-01 | SI-2 | `fin-db-01` / `outdated_openssl` |
| END-10 | Quarantine state and allowed management path verified | asset (workstation, server, database) | high | host isolation state | management path open; quarantined hosts isolated | release-quarantine | RS.MI-01 | IR-4, SC-7 | `eng-ws-01` / `quarantine_broken_mgmt` |
| VUL-01 | Asset has current assessment report | asset (workstation, server, database, api) | medium | scanner report metadata | assessed within 14 days | — | ID.RA-01 | RA-5 | `hr-portal` / `assessment_stale` |
| VUL-02 | High-risk finding has remediation owner | finding | high | finding record | open P1/P2 findings have an owner once the 1-day triage window has elapsed (meta-findings excluded) | open-vuln-ticket | ID.RA-06 | RA-5, PM-4 | `F-001` / `finding_no_owner` |
| VUL-03 | Finding deduplicated across repeat reports | environment | medium | finding store | no two open findings share asset+rule | — | ID.RA-01 | RA-5 | `environment` / `finding_duplicate` |
| VUL-04 | Critical finding has documented SLA | finding | high | finding record | critical findings have SLA due date | open-vuln-ticket | ID.RA-06 | RA-5, SI-2 | `F-002` / `critical_no_sla` |
| VUL-05 | Overdue open finding escalated | finding | high | finding record | findings past SLA are escalated | reevaluate-exceptions | ID.RA-06 | SI-2 | `F-001` / `finding_overdue` |
| VUL-06 | Finding closure requires independent reassessment | finding | high | closure record | closed findings verified by reassessment | open-vuln-ticket | ID.RA-06 | SI-2, CA-7 | `F-003` / `closed_unverified` |
| VUL-07 | Risk exception is scoped and unexpired | exception | high | exception register | exceptions have subject scope, owner and future expiry | reevaluate-exceptions | GV.RM-04 | CA-5, PM-4 | `EXC-001` / `exception_expired` |
| VUL-08 | Exploitation/exposure attributes trace to evidence | finding | medium | finding enrichment provenance | EPSS/KEV values carry a source reference | — | ID.RA-02 | RA-3 | `F-002` / `epss_no_source` |
| SEC-01 | Secret reference has owner | secret | high | secret metadata | owner set | — | PR.DS-01 | IA-5 | `kv/ledger/db-password` / `secret_no_owner` |
| SEC-02 | Secret access follows least privilege | secret | high | secret ACL | readers subset of allowed readers | — | PR.AA-05 | AC-6, IA-5 | `kv/ledger/db-password` / `secret_extra_reader` |
| SEC-03 | Rotation due dates are tracked | secret | medium | secret metadata | rotation due date in the future | rotate-service-secret | PR.DS-01 | IA-5(1) | `kv/ci/registry-token` / `secret_rotation_overdue` |
| SEC-04 | No raw secret leaked in generated evidence | environment | critical | evidence corpus scan | no secret patterns or known secret values in evidence | — | PR.DS-01 | SI-12 | `environment` / `evidence_secret_leak` |
| SEC-05 | Certificates have adequate remaining validity per policy | certificate | high | certificate inventory | valid for >= 30 days | renew-certificate | PR.DS-02 | SC-17 | `hr-portal.lab.internal` / `cert_expiring` |
| SEC-06 | TLS trust chain validated for applicable service | certificate | high | chain validation result | chain validates to lab root | renew-certificate | PR.DS-02 | SC-8, SC-17 | `fin-ledger-api.lab.internal` / `cert_chain_broken` |
| SEC-07 | Certificate registry identifies revoked/obsolete credentials | certificate | medium | certificate registry | revoked/obsolete certificates flagged | — | PR.DS-02 | SC-17, IA-5(2) | `hr-portal.lab.internal` / `cert_revoked_unflagged` |
| SEC-08 | Synthetic sensitive-data canary detected when placed in unauthorized lab location | environment | high | DLP scan result | every canary in unauthorized location detected | — | PR.DS-01 | SI-4, AC-4 | `environment` / `canary_undetected` |
| APP-01 | Internal API requires valid authentication | application | critical | API auth probe | unauthenticated requests rejected | — | PR.AA-03 | IA-2, AC-3 | `app` / `app_auth_off` |
| APP-02 | Cross-department resource access denied | application | high | authorization probe | cross-department reads denied | — | PR.AA-05 | AC-3, AC-4 | `app` / `app_cross_dept` |
| APP-03 | Administrative API route requires privileged role | application | critical | authorization probe | admin routes require admin role | — | PR.AA-05 | AC-6(10) | `app` / `app_admin_open` |
| APP-04 | Untrusted input rejected safely | application | high | input validation probe | malformed input rejected with 4xx | — | PR.PS-06 | SI-10 | `app` / `app_input_unvalidated` |
| APP-05 | App security event forwarded to controller | application | medium | event pipeline check | security events forwarded | — | DE.CM-09 | AU-6, SI-4 | `app` / `app_events_dropped` |
| APP-06 | Application dependency finding tracked | application | medium | SCA tracking | dependency findings tracked | — | ID.RA-01 | SA-11, RA-5 | `app` / `app_sca_untracked` |
| OPS-01 | Required backup exists within retention interval | backup | high | backup catalog | backup age <= 24h | — | PR.DS-11 | CP-9 | `BKP-fin-db-01` / `backup_stale` |
| OPS-02 | Backup restore validated in isolated destination | backup | high | restore test record | restore verified | restore-dataset-from-backup | PR.DS-11, RC.RP-03 | CP-9(1), CP-10 | `BKP-hr-db-01` / `restore_unverified` |
| OPS-03 | Control evidence is recent and hash-verified | environment | high | evidence store | evidence age within limit and hash matches | — | ID.IM-02 | AU-10, SI-7 | `environment` / `evidence_hash_mismatch` |
| OPS-04 | Required configuration baseline is versioned | environment | medium | config repository metadata | baseline under version control | — | PR.PS-01 | CM-2 | `environment` / `baseline_unversioned` |
| OPS-05 | Unauthorized configuration drift detected | asset (workstation, server, database, api, service) | high | config version observations | running config equals approved version | restore-app-config | DE.CM-09 | CM-3, CM-6 | `hr-portal` / `config_drift` |
| OPS-06 | Change execution requires valid approval per policy | environment | high | change log | every executed change has approval | — | PR.PS-01 | CM-3(2) | `environment` / `change_unapproved` |
| OPS-07 | Post-remediation verification recorded | environment | medium | change log | every executed change has verification | — | ID.IM-02 | CM-4(2) | `environment` / `change_unverified` |
| OPS-08 | Failed change has rollback outcome or escalation | environment | high | change log | failed changes have rollback outcome or escalation | — | RC.RP-01 | CP-10, CM-3 | `environment` / `failed_change_no_outcome` |

Evaluator implementations: `backend/app/policies/evaluators.py`. Positive/negative tests: `backend/tests/test_controls.py`.
Statuses: pass, fail, unknown (source unavailable or observation missing — never counted as pass), not_applicable, exception (active, scoped, unexpired).
