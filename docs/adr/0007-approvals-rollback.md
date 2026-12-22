# ADR 0007-approvals-rollback: Workflow approvals and rollback

Status: accepted (2026-12-22)

## Context
Changes must be approved for the exact plan and safely undone or escalated.

## Decision
Plans carry version+hash; approvals bind to both; execution revalidates the hash against current state, locks per target, requires an idempotency key, retries only transient errors, verifies independently via the policy engine, rolls back reversible changes and escalates irreversible ones.

## Consequences
Prevents approve-then-change and duplicate execution; some workflows (revocation) intentionally cannot roll back.
