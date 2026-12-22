# ADR 0009: Criteria for introducing Rust or distributed workers

- **Status:** Accepted (design baseline)
- **Date:** 2026-12-19

## Context

Rust can reduce memory use and improve speed for byte-level or CPU-heavy work, but a mixed-language core adds build, packaging, debugging, and review cost. Distributed workers can add scale and durability, but they add queues, networking, coordination, and operational burden. Measured justification is required; microservices, Kubernetes, Redis, and complex event systems are rejected without a measured requirement.

## Decision

### Rust

1. **No Rust in v0.1.** Implement core logic in Python and prefer mature scientific parsers and libraries.
2. Introduce Rust only after benchmarking on small, medium, and large synthetic datasets identifies a specific hot path with a recorded target metric (wall time, peak memory, or allocation behavior).
3. Before adding Rust, show that algorithmic or Python-level improvements and existing native libraries are insufficient. Record before and after measurements with hardware context.
4. Any Rust component must be a narrow, isolated library or tool with a stable, versioned interface and its own tests. Do not rewrite unrelated business logic. Keep Python as the orchestrating language.
5. Add build and distribution for all supported platforms to CI, with dependency pinning and supply-chain checks. If maintenance cost outweighs the measured benefit, do not add it.

### Distributed workers

1. **No distributed workers in v0.1.** Use the single-process bounded job manager and database job records (ADR 0005).
2. Consider separating workers only when at least one measured condition holds:
   - jobs must continue or survive when the backend process is down, beyond simple restart recovery;
   - job runtime, CPU, memory, or throughput exceeds what one node and bounded concurrency can deliver for a real workload;
   - multiple users or multiple hosts need to submit and run jobs;
   - isolation requirements demand execution on a separate host rather than a local container.
3. When a condition is met, first use the existing PostgreSQL-compatible database as the job queue with a minimal worker process and claim protocol. Measure it. Add Redis or another broker only if database queuing is measured as a bottleneck, and document the added failure modes.
4. Add Kubernetes only if target deployment requires it. Keep the single-node deployment mode.
5. Keep module service interfaces free of in-process assumptions so a worker can call the same domain logic. Workers use the same contracts, evidence records, artifact store rules, and execution boundary as the monolith.
6. Do not use remote workers to bypass local isolation controls. Each worker enforces the same allow-lists, limits, and no-network defaults.

## Consequences

- The v0.1 codebase stays single-language for business logic and simple to install.
- Some workloads may be slower until profiling shows a real bottleneck. That is accepted.
- Future extraction is possible because modules and workers share boundaries and contracts.
- Any future Rust or distributed component will carry extra maintenance and security review.

## Alternatives considered

- **Rust core now:** rejected. No profile exists and the project would carry mixed-language cost before value is shown.
- **Celery/Redis or a message broker now:** rejected. No measured need and it breaks simple local operation.
- **Kubernetes or remote workers now:** rejected; explicitly outside v0.1 scope.

## Review triggers

- Benchmark results identify a measured hot path.
- Jobs cannot finish within acceptable single-node limits.
- Job durability across backend downtime becomes a required workflow.
- Multi-user, multi-host, or HPC deployment is requested.
- Local container execution cannot meet an isolation or resource requirement.
