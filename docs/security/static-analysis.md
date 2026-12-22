# Static analysis and dependency triage

| check | tool | gate | result (run 20261222T160007Z) |
|---|---|---|---|
| lint | ruff 0.8.4 (E,F,W,I,B,S,UP) | any finding | 0 findings |
| security lint | bandit (gate: medium+ severity) | medium/high | 0 medium/high; 5 low (triaged below) |
| dependencies | pip-audit on requirements.lock | any known vuln | 0 after upgrades (see below) |
| secrets | scripts/secret_scan.py | any unallowlisted hit | 0 hits; 3 allowlisted files with reasons |

**Dependency remediation during the build.** The first pip-audit run reported 38 advisories in 3 pinned packages: starlette 0.41.3
(via fastapi 0.115.6), PyJWT 2.10.1 and pytest 8.3.4. Upgraded to fastapi 0.168.4 / starlette 1.11.2, PyJWT 2.15.1, pytest 9.2.0; the
full test suite was re-run (268 passed) and pip-audit then reported no known vulnerabilities.

**Bandit low-severity triage (not suppressed in code; recorded here).**
1. `B105` "bearer" in `api/app.py` — OAuth `token_type` literal, not a credential.
2. `B105` "RB-09-secret-exposure" in `services.py` — runbook identifier.
3. `B105` in `simulator/seed.py` — boolean field named like a credential in synthetic data.
4. `B311` in `local_lab.py` — seeded PRNG used deliberately for *reproducible synthetic* dataset rows; never for secrets (secrets use `secrets`/Fernet).
5. `B405` in `findings/normalize.py` — only `ParseError` is imported from the stdlib; parsing uses defusedxml with `forbid_dtd=True`.

**Not available here:** container image scanning (no images built), IaC scanning (checkov/tfsec not installed), CodeQL.
