# ADR 0001: Modular monolith with one backend deployable

- **Status:** Accepted (design baseline)
- **Date:** 2026-12-19

## Context

BioSecLab has five planned capability areas that share artifacts, jobs, evidence records, policies, and reporting. The first release targets one local user on one node. Microservices, a message bus, or a distributed queue would add deployment and debugging cost before any measured need exists. Later, some modules may need independent scaling or deployment, so their business logic must not be tied to the monolith transport.

## Decision

1. Build one backend application process for v0.1. It hosts the FastAPI API and the bounded in-process job manager and uses one relational database.
2. Use clear internal Python package boundaries:
   - `domain`: shared contracts and result semantics;
   - `modules`: Sentinel, Workflow Assurance, Chaos Lab, Gate, LabRange;
   - shared `core`: jobs, audit, evidence, reporting;
   - infrastructure: `persistence`, `plugins`, `execution`, `adapters`, `api`, `cli`.
3. Modules communicate through shared domain contracts, the service layer, and stored evidence records. They do not import each other's private internals.
4. The CLI calls the same service layer in-process. The frontend is an API client only.
5. Keep service interfaces typed and versioned so a module can later be extracted behind an HTTP or worker boundary without rewriting its business logic.
6. The build stays single-process. Do not add microservices, Redis, distributed queues, Kubernetes, or an event bus without a measured requirement.

## Consequences

- Simple local install, one database, one transaction boundary, and straightforward tests.
- Package boundaries must be enforced by review and static checks (import rules, typing, contract tests).
- Internal calls are in-process; there is no process isolation between modules. Untrusted code runs only through the execution boundary, never as an in-process module.
- Single-node throughput and availability limits apply until a later decision replaces them.

## Alternatives considered

- **Microservice per capability:** rejected for v0.1. No measured scaling, team, or isolation requirement justifies the operational cost.
- **Single Python package without internal boundaries:** rejected because it would make later separation and ownership harder.
- **Separate logic in the CLI and web UI:** rejected to prevent behavior drift and duplicated validation.

## Review triggers

- A measured requirement for independent scaling, deployment, or failure isolation of a module.
- Separate team ownership or release cadence for a module.
- A module must run on another host or continue when the backend is down.
