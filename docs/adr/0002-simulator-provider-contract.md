# ADR 0002-simulator-provider-contract: Simulator / live provider contract

Status: accepted (2026-12-22)

## Context
No real enterprise or heavy tools are available; results must never be fabricated.

## Decision
A deterministic simulator persists environment state and exposes only observations; failures are introduced solely by named fault injectors; controls evaluate observations. Live tools plug in as adapters producing the same observation/finding shapes and are labelled per evidence class.

## Consequences
Same code paths in every profile. Simulated results are clearly SIMULATED and cannot be presented as live.
