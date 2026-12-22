# Remediation workflows (18)

Generated from `backend/app/workflows/catalog.py`. Every workflow: prerequisites → dry-run changes → approval (unless pre-approved low-risk in the simulation profile) → revalidate plan hash → snapshot → apply (≤3 attempts on transient errors) → independent postcondition (policy engine re-check) → success, or rollback + re-check, or escalation (`needs_attention` + incident).

| workflow | title | target | risk | pre-approved | reversible | rollback / compensation | verified by | safety scope |
|---|---|---|---|---|---|---|---|---|
| `reconcile-asset-owner` | Reconcile unowned asset with approved owner | asset | low | True | True | restore_before_state | workflow-specific check | simulated lab state only |
| `disable-identity` | Disable unauthorized or dormant identity | identity | medium | False | True | restore_before_state | IAM-02, IAM-09 | simulated lab state only |
| `remove-privileged-membership` | Remove unauthorized privileged/out-of-baseline groups | identity | medium | False | True | restore_before_state | IAM-04 | simulated lab state only |
| `revoke-identity-sessions` | Revoke sessions and grants (compromised identity) | identity | high | False | False | none: revoked credentials are not resurrected; recovery requires approved credential reissue | IAM-02, IAM-09 | simulated lab state only |
| `remove-expired-vpn-peer` | Remove expired VPN peer | peer | low | True | False | none: re-enabling an expired peer violates policy; issue a new peer via request | NET-07 | simulated lab state only |
| `restore-firewall-policy` | Restore approved zone/firewall policy | environment | high | False | True | restore_before_state | NET-01, NET-02, NET-03, NET-04, NET-08, NET-09 | isolated lab ruleset (simulated OPNsense/nftables); host firewall never touched |
| `quarantine-endpoint` | Quarantine endpoint preserving management path | asset | high | False | True | restore_before_state | END-10 | simulated lab state only |
| `release-quarantine` | Release recovered endpoint from quarantine | asset | medium | False | True | restore_before_state | END-10, END-02, END-04 | simulated lab state only |
| `restore-monitoring-agent` | Restart stopped monitoring agent | asset | low | True | True | restore_before_state | END-02 | simulated lab state only |
| `remediate-outdated-package` | Upgrade package to approved version | asset | medium | False | True | restore_before_state | END-09 | simulated lab state only |
| `close-unapproved-listener` | Close unapproved network listener | asset | medium | False | True | restore_before_state | END-04 | simulated lab state only |
| `restore-file-permissions` | Restore approved file permissions | asset | low | True | True | restore_before_state | END-08 | simulated lab state only |
| `rotate-service-secret` | Rotate lab service secret with consumer verification | secret | medium | False | True | repoint consumers to previous secret version (retained during grace period) | SEC-03 | local encrypted lab secret store (OpenBao stand-in); values never written to evidence |
| `renew-certificate` | Renew lab server certificate and verify trust | certificate | low | True | True | restore_before_state | SEC-05, SEC-06 | local lab CA (step-ca stand-in); synthetic *.lab.internal names only |
| `restore-app-config` | Restore versioned application configuration | asset | medium | False | True | restore_before_state | OPS-05 | simulated lab state only |
| `open-vuln-ticket` | Open remediation ticket for high-risk finding | finding | low | True | True | revert finding status/owner/ticket fields | VUL-02, VUL-04 | finding records in control-plane DB |
| `restore-dataset-from-backup` | Restore dataset from verified backup | dataset | medium | False | True | restore is staged in isolated dir; promotion only after checksum match, else discard | workflow-specific check | lab runtime data directory only (Restic stand-in) |
| `reevaluate-exceptions` | Expire lapsed exceptions and escalate overdue findings | environment | low | True | True | restore exception statuses and escalation flags | VUL-05, VUL-07 | exception and finding records |

Timeout: 60 s per workflow apply step. Irreversible workflows (credential revocation, expired-peer removal) never 'resurrect' access; on verification failure they escalate.
