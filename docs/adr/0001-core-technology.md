# ADR 0001-core-technology: Core technology

Status: accepted (2026-12-22)

## Context
Need a typed, testable API with migrations, runnable on a 1-CPU host without containers.

## Decision
Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic; SQLite for the simulation profile, PostgreSQL for local-core. Go and PowerShell not used (no justified component, no toolchain/Windows lab).

## Consequences
Fast iteration and one language for logic and tests. PostgreSQL path is untested until local-core is run.
