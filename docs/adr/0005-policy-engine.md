# ADR 0005-policy-engine: Policy engine

Status: accepted (2026-12-22)

## Context
Controls must be versioned, deterministic, and never report unknown as pass.

## Decision
YAML catalog (source of truth) + Python evaluators registered by ID; loader rejects missing evaluators/duplicates; exceptions applied only to fail results with exact subject and future expiry; two-phase evaluation (environment controls, then finding-store controls).

## Consequences
Each control has catalog-driven positive and negative tests. Adding a control needs YAML + evaluator + fault.
