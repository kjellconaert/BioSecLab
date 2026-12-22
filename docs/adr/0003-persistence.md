# ADR 0003: Persistence with SQLAlchemy 2, Alembic, SQLite first

- **Status:** Accepted (design baseline)
- **Date:** 2026-12-19

## Context

BioSecLab needs durable records for artifacts, jobs, evidence, workflow provenance, policies, approvals, experiments, and audit events. v0.1 is a single-user, single-node local install. A shared multi-user deployment may need PostgreSQL later. File contents are large and must stay outside the database.

## Decision

1. Use **SQLAlchemy 2** for models and repositories and **Alembic** for all schema migrations.
2. Use **SQLite** as the default v0.1 database. Enable foreign keys, set a busy timeout, keep write transactions short, and run external work outside database transactions.
3. Allow **one backend process** and one active job manager per database in v0.1. Use a single-writer rule or lock so the CLI and backend do not run competing job managers or conflicting migrations.
4. Keep a **tested PostgreSQL-compatible path**:
   - use portable column types and explicit application-generated IDs (for example UUID strings) instead of database-specific ID behavior;
   - store timestamps in UTC with explicit timezone handling;
   - use SQLAlchemy JSON columns through portable abstractions;
   - do not use SQLite-only SQL in repositories or business logic;
   - run migrations and persistence tests against both SQLite and PostgreSQL when PostgreSQL is available in CI.
5. Store only metadata and references in the database. File bytes stay in the artifact store (ADR 0004).
6. Store version identifiers with records that form part of evidence. Keep migration history linear and reviewed.
7. Audit events are append-only through service and repository APIs: no update or delete operations are exposed, and timestamps and sequence order are recorded. Full tamper-evident audit export is deferred beyond v0.1.
8. Represent provenance as relational records and typed edges. Do not add a graph database.

## Consequences

- Zero-administration local install with a single database file.
- SQLite limits concurrent writers. Bounded job concurrency and short transactions matter.
- PostgreSQL compatibility requires discipline in reviews and tests; it is not proven until CI runs those tests.
- No large blobs in database backups; database and artifact store must be backed up together.
- Append-only at the application layer is not cryptographic tamper evidence. A local user with file access could still edit the database file.

## Alternatives considered

- **PostgreSQL from day one:** rejected for v0.1 because it adds an external service and setup burden for one local user. Keep it as the tested path for shared deployments.
- **Graph database for provenance:** rejected. Relational edges meet v0.1 needs and avoid another service.
- **Document or embedded key-value store only:** rejected because foreign keys, versioned evidence records, and migrations benefit from a relational model.
- **Storing files in the database:** rejected for size, backup, and streaming reasons.

## Review triggers

- Multi-user or shared deployment.
- Measured SQLite write contention or database size problems.
- Audit records need tamper evidence or external archival.
- A graph query need that relational queries cannot meet efficiently.
