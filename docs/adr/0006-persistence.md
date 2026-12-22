# ADR 0006-persistence: Persistence and audit

Status: accepted (2026-12-22)

## Context
Need tamper evidence without claiming immutability.

## Decision
Relational store with CHECK/UNIQUE constraints; SHA-256 hash-chained audit table; evidence files hashed at write time and verified on read.

## Consequences
Tampering is detectable, not preventable: a DB admin could rewrite the whole chain. Documented as residual risk.
