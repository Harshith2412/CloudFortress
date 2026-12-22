# Security policy

CloudFortress is a lab/portfolio platform that operates on a **simulated** enterprise. Do not point it at systems you do not own.

* Report vulnerabilities privately to the maintainer; do not open public issues for exploitable defects.
* Safety design: assessment targets are restricted to the exact lab allowlist (`backend/app/integrations/scope.py`);
  exploitation tooling (Metasploit, sqlmap) is intentionally not integrated; lab fault injection exists only in the
  `simulation` profile and requires the admin role.
* Threat model and residual risks: `docs/security/threat-model.md`. Static-analysis triage: `docs/security/static-analysis.md`.
