# Incident & exercise reports (lab exercises, SIMULATED)

Timestamps are simulator-clock values copied from recorded job steps; these are injected exercises, not naturally observed incidents.

## EX-1: failed configuration restore (RB-07)

Job `JOB-18aedafcf20c` — workflow `restore-app-config` on `hr-portal`.

| seq | step | status | at | detail |
|---|---|---|---|---|
| 1 | revalidate | ok | 2026-12-01T09:00:00 | {"plan_hash": "3605bd03b9db390153f9f10c028befcca9743a5d70c25fbfe8371d897d799641"} |
| 2 | snapshot | ok | 2026-12-01T09:00:00 | {"keys": ["agent", "approved_config_version", "approved_file_perms", "approved_listeners", "approved_local_admins", "ass |
| 3 | apply | ok | 2026-12-01T09:00:00 | {"attempt": 1, "applied": ["config_version"]} |
| 4 | verify | failed | 2026-12-01T09:00:00 | {"detail": "injected postcondition failure"} |
| 5 | rollback | ok | 2026-12-01T09:00:00 | {"outcome": "rolled_back", "recheck_equals_before": true} |
| 6 | finish | rolled_back | 2026-12-01T09:00:00 | {} |

Rollback: [{'strategy': 'restore_before_state', 'outcome': 'rolled_back', 'detail': {'restored': 'asset snapshot'}, 'at': '2026-12-01T09:00:00'}]

**Response.** Postcondition failed (injected) → automatic rollback → re-check confirmed state equals snapshot → drift still reported by OPS-05, so the finding stayed open and a new plan was required.
**Lessons learned.** Rollback restores the *pre-change* state, which here is the drifted state: rollback is containment, not remediation.

## EX-2: endpoint loss of visibility (RB-05)

Scenario SC-15 outcome **pass**. Observed: `{"monitor": {"accepted": 1, "duplicates": 0, "invalid": [], "incidents": ["INC-9593b8bf45"]}}`

**Lessons learned.** Heartbeat detection depends on the monitor cadence; alert dedup keeps one incident per runbook+asset.
