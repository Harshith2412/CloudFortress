# ADR 0003-identity: Identity design

Status: accepted (2026-12-22)

## Context
Need real token verification without a running IdP in the build environment.

## Decision
Keycloak (OIDC, RS256 via JWKS) for live profiles; a simulation-only HS256 login that settings validation refuses outside the simulation profile. Token roles are intersected with the operator directory.

## Consequences
OIDC path is contract-tested only. Sim mode cannot silently leak into other profiles.
