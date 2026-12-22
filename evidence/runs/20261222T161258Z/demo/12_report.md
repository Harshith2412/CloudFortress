# CloudFortress Summary Report

- Profile: **simulation** (results are SIMULATED)
- Simulation clock: 2026-12-01T09:00:00+00:00
- Assessment run: RUN-3e5ba3ab9a

## Control coverage

Formula: `pass / (pass + fail + unknown + exception)`; denominator 279 of 300 evaluations.

| status | count |
|---|---|
| pass | 277 |
| fail | 2 |
| unknown | 0 |
| not_applicable | 21 |
| exception | 0 |

Pass ratio: 0.9928

## Failing or unknown controls

| control | subject | reason |
|---|---|---|
| IAM-06 | u.grace | dormant: last login 40d ago (>30) |
| OPS-05 | hr-portal | running v3-local-edit != approved v3 |

## Findings (by risk)

| id | subject | priority | score | status | source class |
|---|---|---|---|---|---|
| F-8be35615257c | environment | P1 | 9.5 | closed | SIMULATED |
| F-9a2ae4e916c7 | environment | P2 | 7.5 | closed | SIMULATED |
| F-d784bdef3784 | hr-portal | P2 | 7.5 | open | SIMULATED |
| F-e14afacbdfa0 | u.grace | P3 | 4.5 | open | SIMULATED |

## Remediation jobs

| job | workflow | target | status | approval |
|---|---|---|---|---|
| JOB-62b1fcaaf075 | restore-firewall-policy | environment | succeeded | APR-55d28b01f572 |
| JOB-18aedafcf20c | restore-app-config | hr-portal | rolled_back | APR-a2edddc403d0 |

_All environment observations in the simulation profile are SIMULATED; they are not observations of a real enterprise._
