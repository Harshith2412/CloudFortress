# ADR 0008-telemetry-deployment: Telemetry and deployment profiles

Status: accepted (2026-12-22)

## Context
Heavy tools cannot all run at once on small hosts; cloud must be opt-in.

## Decision
Normalized event envelope with source/ingest timestamps, stable IDs and 15-minute dedup; Prometheus exposition from the API; four profiles (simulation, local-core, local-extended, cloud-ready) with Compose profiles and OpenTofu gated by deploy_enabled=false.

## Consequences
Baseline never depends on heavy tools; cloud cannot be created accidentally.
