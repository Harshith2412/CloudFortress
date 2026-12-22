# Scenario results

Total 32, pass 32, fail 0, skipped 0.

| id | title | source class | outcome | seconds |
|---|---|---|---|---|
| SC-01 | Duplicate inventory ingestion reconciles the same asset | SIMULATED | pass | 1.311 |
| SC-02 | Unowned asset detected | SIMULATED | pass | 0.753 |
| SC-03 | Unauthorized user detected and disabled | SIMULATED | pass | 1.007 |
| SC-04 | Privilege drift detected and corrected | SIMULATED | pass | 0.977 |
| SC-05 | Expired access grant rejected | SIMULATED | pass | 0.692 |
| SC-06 | Dormant identity reported | SIMULATED | pass | 0.76 |
| SC-07 | Invalid, expired or wrongly scoped token denied | LIVE_LOCAL | pass | 0.643 |
| SC-08 | Cross-department API access denied | LIVE_LOCAL | pass | 0.699 |
| SC-09 | Non-approver cannot approve a change | LIVE_LOCAL | pass | 0.709 |
| SC-10 | Operator cannot bypass approval through direct API | LIVE_LOCAL | pass | 0.656 |
| SC-11 | Approval invalidated by changed plan | SIMULATED | pass | 0.705 |
| SC-12 | Network policy blocks unauthorized test connectivity | SIMULATED | pass | 0.899 |
| SC-13 | Network configuration drift restored | SIMULATED | pass | 0.942 |
| SC-14 | Revoked test peer loses simulated access | SIMULATED | pass | 0.976 |
| SC-15 | Missing endpoint heartbeat produces alert | SIMULATED | pass | 0.742 |
| SC-16 | Test endpoint quarantine and release verified | SIMULATED | pass | 0.85 |
| SC-17 | Approved vulnerability report ingested and deduplicated | SIMULATED | pass | 0.631 |
| SC-18 | Missing exploitability data retained as unknown | SIMULATED | pass | 0.634 |
| SC-19 | Risk priority changes with documented asset criticality | SIMULATED | pass | 0.673 |
| SC-20 | Overdue remediation appears in SLA queue | SIMULATED | pass | 1.17 |
| SC-21 | Finding reopens when failed verification recurs | SIMULATED | pass | 1.081 |
| SC-22 | Certificate expiry detected and renewal validated | LIVE_LOCAL | pass | 0.924 |
| SC-23 | Secret rotation completes without leaking secret values | LIVE_LOCAL | pass | 0.807 |
| SC-24 | Synthetic sensitive-data canary produces evidence | LIVE_LOCAL | pass | 0.73 |
| SC-25 | Configuration hardening drift detected and remediated | SIMULATED | pass | 1.132 |
| SC-26 | Backup restored and contents verified | LIVE_LOCAL | pass | 0.766 |
| SC-27 | Connector timeout handled with bounded retry | SIMULATED | pass | 1.824 |
| SC-28 | Duplicate job submission does not repeat change | SIMULATED | pass | 0.752 |
| SC-29 | Injected postcondition failure triggers rollback and re-check | SIMULATED | pass | 0.848 |
| SC-30 | Out-of-scope assessment target rejected | LIVE_LOCAL | pass | 0.584 |
| SC-31 | Evidence hash mismatch detected | LIVE_LOCAL | pass | 0.785 |
| SC-32 | Unknown/unavailable control source never reported as pass | SIMULATED | pass | 0.936 |
