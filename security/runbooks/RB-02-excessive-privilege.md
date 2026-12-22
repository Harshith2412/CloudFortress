# RB-02-excessive-privilege: Excessive privilege / privilege drift

**Trigger:** IAM-04/IAM-08 failure or privilege_change event (events: privilege_change)
**Default severity:** high

## Triage checks
Diff groups vs department baseline; locate approving change record.

## Severity guidance
Raise one level when the affected asset has criticality 5 or sits in the dmz/vpn zone; lower one level for disposable lab assets in `env=dev`.

## Containment options
- `remove-privileged-membership` (see docs/operations/workflows.md)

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
