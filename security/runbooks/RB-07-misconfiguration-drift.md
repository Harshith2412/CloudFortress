# RB-07-misconfiguration-drift: Misconfiguration drift / failed change

**Trigger:** OPS-05/NET-08/END-08 failure or failed remediation job (events: config_drift)
**Default severity:** medium

## Triage checks
Compare running config hash to approved baseline; identify change author.

## Severity guidance
Raise one level when the affected asset has criticality 5 or sits in the dmz/vpn zone; lower one level for disposable lab assets in `env=dev`.

## Containment options
- `restore-app-config` (see docs/operations/workflows.md)
- `restore-firewall-policy` (see docs/operations/workflows.md)
- `restore-file-permissions` (see docs/operations/workflows.md)

## Approval
Approver role required for any workflow not marked `pre_approved`; the plan author and executor cannot approve. The exact plan version and hash are recorded.

## Evidence retention
Job evidence (hash-recorded), assessment runs and audit events. Secret values are never captured.

## Recovery validation
Independent policy re-evaluation of the related controls must pass; incident closure is blocked until every linked plan executed with a verified job.

## Escalation
Failed verification with failed or impossible rollback sets the job to `needs_attention`, opens an incident and halts dependent actions.

## Lessons learned
Record root cause, control gap, and any catalog/test change in the incident timeline before closure.
