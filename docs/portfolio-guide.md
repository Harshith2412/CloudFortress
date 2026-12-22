# Portfolio guide

Honesty rules: everything below is a **lab project on a simulated enterprise**. Do not describe it as production experience, a real
deployment, or as integrating tools that were not run (see `integrations/manifest.yaml`). Numbers come from the recorded evidence run and
apply only to that single small host.

## Verified features (cite the evidence run)
Policy engine with 60 versioned controls (each with positive and negative tests); 18 approval-gated remediation workflows with independent
re-verification and rollback/escalation; risk prioritization that keeps unknown exploitability unknown; tamper-evident audit chain and hashed
evidence; OIDC token verification (contract-tested); 32 reproducible lab scenarios; real local PKI, encrypted secret rotation, encrypted
backup/restore, an Ansible lab playbook with check/diff/idempotency; browser UI verified in headless Chromium.

## Resume bullet candidates (edit to taste; keep the qualifiers)
* Built a security control-assurance platform (Python/FastAPI/SQLAlchemy) for a simulated 22-asset enterprise: 60 executable controls,
  18 approval-gated remediation workflows, and 32 reproducible lab scenarios, all passing in a recorded evidence run.
* Designed change-safety controls — separation of duties, approvals bound to plan version/hash, idempotency keys, per-target locking,
  bounded retry and automatic rollback; 5/5 injected post-change failures rolled back and re-verified in measurement runs.
* Wrote 268 automated tests (unit, API security-negative, orchestration, end-to-end, migrations) at 90% line coverage, plus lint, Bandit,
  pip-audit and secret-scanning gates; remediated all 38 pip-audit advisory entries (3 packages) found during the build.
* Implemented SSRF-resistant assessment scoping (exact allowlist, resolved-IP checks, DNS-rebinding and redirect defences) and
  hardened ingestion of scanner reports (defusedxml, schema validation, fingerprint deduplication).

## 5–10 minute demo script
1. (1 min) `make doctor` — show profile honesty: what is and isn't available.
2. (1 min) `make sim-up`, log in as `analyst1`; point at the **SIMULATED** badge and the integrations page statuses.
3. (2 min) Admin injects `user_to_db_allow` (`cli fault`), analyst runs an assessment → NET-01 fails → P1 finding with score breakdown.
4. (2 min) Operator previews `restore-firewall-policy`; show operator cannot approve (403); approver approves; execute; job steps show
   revalidate → apply → verify; re-assessment closes the finding by reassessment.
5. (1 min) Inject `fail_postcondition` hook; re-run → `rolled_back` with re-check; explain rollback = containment.
6. (1 min) Audit page: hash chain verified; evidence hash verify button.
7. (1 min) Close with limitations: no live Keycloak/Wazuh/Greenbone run, SQLite only, OpenTofu validate blocked.

## Design interview questions to prepare
* Why bind approvals to a plan hash, and why revalidate at execution time? (TOCTOU between approval and change.)
* Why count `unknown` in the coverage denominator? (Missing data must lower, not inflate, assurance.)
* Why can't revocation be rolled back? (Never resurrect a possibly compromised credential; compensate with reissue.)
* How would you make the audit log actually immutable? (WORM storage / external anchoring of chain heads.)
* What breaks first at scale? (Synchronous execution, single-process rate limiting, SQLite; move to a queue worker, shared limiter, PostgreSQL.)
