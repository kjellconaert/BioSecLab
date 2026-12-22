# ADR 0005: Durable job records with an in-process bounded job manager

- **Status:** Accepted (design baseline)
- **Date:** 2026-12-19

## Context

Hashing, validation, parser comparison, workflow import, fault experiments, and export signing can take seconds to minutes. Users need progress, structured errors, safe cancellation, and a durable record of what ran. v0.1 runs on one node for one user. A separate queue or broker adds services and failure modes before a measured requirement exists.

## Decision

1. Store jobs durably in the relational database with states `queued`, `running`, `succeeded`, `failed`, and `cancelled` (plus recorded error details and progress).
2. Run a **bounded in-process job manager** inside the single backend process for v0.1. It enforces a configured concurrency limit and keeps job work outside long database transactions.
3. Each job records type, parameters (redacted where needed), timestamps, progress, resource budget, attempts where relevant, linked analysis runs or experiments, and structured errors.
4. Cancellation is cooperative and safe: set a cancel request, interrupt the active step through the execution boundary, terminate its process group or container, run cleanup, then mark the job `cancelled`. Never claim cancellation of a step that could not be stopped.
5. On backend startup, jobs left in `running` state are marked failed or interrupted with a clear reason. No silent restart of side-effecting work.
6. External tools and pipeline steps run through the execution boundary, not inside the job manager process.
7. Enforce a single active job manager per database in v0.1. The CLI starts one only if no backend manager holds the lock, or performs bounded synchronous use cases through the service layer.
8. Do not add Redis, Celery, a broker, or a distributed queue until the review triggers below are met.

## Consequences

- Progress and cancellation work locally with no extra infrastructure.
- The job history survives backend restarts; running work does not automatically resume.
- A backend crash or machine shutdown interrupts running jobs. Cleanup of orphaned temporary workspaces must run at startup.
- Job throughput is bounded by one process and local resources.
- Long CPU-bound work in the job manager must not block API responsiveness. Blocking work belongs in external processes or a carefully bounded worker pool.

## Alternatives considered

- **Synchronous API calls only:** rejected because long jobs need progress, cancellation, and durable history.
- **External queue/broker from day one:** rejected. No measured need and it breaks simple local deployment.
- **OS scheduler or cron:** rejected. It gives weak progress, state, and cancellation semantics.
- **Distributed workers now:** rejected; see ADR 0009 for criteria.

## Review triggers

- Jobs must survive backend downtime or continue while the UI is closed.
- Measured job throughput, latency, or concurrency exceeds the single-process budget.
- Multiple users or hosts need to submit work.
- A job type needs isolation stronger than the execution boundary provides.
