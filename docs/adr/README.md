# Architecture Decision Records

These ADRs record the design decisions for BioSecLab that are expensive to reverse. They were accepted as the design baseline on 2026-12-19 for the v0.1 architecture. Update an ADR with a new status and date when a decision changes; do not rewrite history silently.

## Index

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-modular-monolith.md) | Modular monolith with one backend deployable | Accepted |
| [0002](0002-backend-frontend-stack.md) | Python/FastAPI backend and React/TypeScript/Vite frontend | Accepted |
| [0003](0003-persistence.md) | SQLAlchemy 2 + Alembic, SQLite first, PostgreSQL-compatible path | Accepted |
| [0004](0004-artifact-storage.md) | Local content-addressed artifact storage with separated namespaces | Accepted |
| [0005](0005-job-execution.md) | Durable job records with an in-process bounded job manager | Accepted |
| [0006](0006-plugin-process-boundary.md) | Versioned plugin contract; untrusted plugins run out-of-process | Accepted |
| [0007](0007-container-runtime.md) | Rootless Podman preferred, Docker-compatible adapter, Apptainer later | Accepted |
| [0008](0008-api-versioning.md) | Versioned `/api/v1` API and versioned evidence and plugin schemas | Accepted |
| [0009](0009-rust-and-distributed-workers.md) | Criteria for introducing Rust or distributed workers | Accepted |
| [0010](0010-reporting-and-evidence-export.md) | Unified reporting envelopes, portable evidence bundles, and scoped standards adapters | Accepted |

## Related documents

- [Architecture overview](../architecture/overview.md)
- [Threat model](../security/threat-model.md)
- [Scope (v0.1)](../scope.md)

## Template

```markdown
# ADR NNNN: Title

- Status: Proposed | Accepted | Superseded by ADR NNNN
- Date: YYYY-MM-DD

## Context
## Decision
## Consequences
## Alternatives considered
## Review triggers
```
