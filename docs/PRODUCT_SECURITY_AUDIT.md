# Product security audit

The initial repository implemented the infrastructure assurance domain rather than the originally
planned multi-tenant cloud-native SaaS. Existing code and evidence are retained; this additional
track provides a distinct, executable product-security component.

## Independently observed results

- Original infrastructure suite: 268 tests passed in the review environment.
- New product-security suite: 96 tests passed. See evidence/portfolio-audit/product-tests.xml.
- Local demo: cross-tenant lookup rejected (404); authorized submit/approval completed; simulated
  SSH exposure evaluation changed from FAIL to PASS; valid artifact verified and altered artifact rejected.
- 21 substantive API operations, 3 fictional tenants and 12 fictional identities.
- 44 distinct observation-level cloud controls; 16 simulated remediation types.
  These evaluate normalized resource fixtures; only a subset is derived from AWS-shaped config
  documents and none evaluates AWS effective permissions or performs a live cloud change.
- Ed25519 verification is a real local cryptographic check, not Cosign, an OCI registry or SLSA attestation.

## Reproduce

From the project root after creating a virtual environment and installing the repository requirements:

    make product-test
    make product-demo
    make product-serve

The server binds to loopback only; generated local lab tokens are printed once and stored as digests.
Use the token as an Authorization: Bearer header. Token revocation is checked against current
membership on each request. Treat these as local demo credentials and do not expose this service publicly.
Reinitialize with a new isolated database if demo credentials are lost.

The new track was verified against the review environment's installed dependencies, not every exact
original lockfile pin. The CI definition includes the new suite but the GitHub-hosted run is unverified.

## Remaining gaps

The product is modular but not five independently deployed microservices. Live Keycloak/OIDC,
production session management, per-service data isolation, real object storage, Kubernetes policies,
AWS SDK inventory, workload runtime signals, authenticated ZAP, registry, SBOM and Cosign gates,
fully persisted live remediation and cloud deployment remain unverified or unimplemented in this track.
The local prototype is appropriate to describe as a tenant-isolated SaaS security lab, not as a
production cloud-native security platform. The normalized posture simulator must not be described
as a live AWS scanner.

## Resume claim

Built a local FastAPI multi-tenant service-desk security lab with 21 authenticated API operations;
verified cross-tenant data isolation, role-scoped approvals and artifact-integrity rejection across a
96-test product-security suite. Implemented 44 simulated cloud posture checks and 16 scoped remediation
types with independent approval and stale-plan rejection.
