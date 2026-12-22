# ADR 0007: Rootless Podman as the preferred container runtime

- **Status:** Accepted (design baseline)
- **Date:** 2026-12-19

## Context

BioSecLab runs external validators, parsers, and synthetic pipelines whose code and inputs are not fully trusted. Rootless Podman is preferred, with Docker compatibility where practical and Apptainer later for HPC. Container isolation is one defence layer, not a guarantee.

## Decision

1. Define an **execution adapter interface** that hides runtime command details from modules.
2. **Preferred runtime:** rootless Podman. Run containers as a non-root user, with no network by default, read-only mounts where possible, a disposable writable workspace only where needed, and CPU, memory, PID, and wall-clock limits. Pin images by digest. Drop capabilities where practical and use seccomp/AppArmor/SELinux where available. Do not mount host container sockets or broad host directories.
3. **Docker compatibility:** provide an adapter where practical for users who have Docker, applying the same controls as far as the runtime allows. Missing controls must be visible in evidence and docs, not assumed.
4. **Apptainer/Singularity:** later adapter for HPC needs. Do not implement in v0.1.
5. **Local subprocess backend:** a restricted fallback for explicitly trusted development tools. It runs without container isolation, so its weaker isolation is recorded in evidence and shown in docs and UI. It must still use executable allow-lists, argument arrays, timeouts, workspace isolation, limits where available, cleanup, and no shell.
6. Record the runtime, image reference, image digest, effective limits, and isolation mode in evidence for every containerized check. Report unsupported or unavailable runtime as `NOT_RUN` or `ERROR`, never `PASS`.
7. Require images to be available locally for offline use. Do not pull images silently during intake or analysis.
8. State in docs and UI that containers do not guarantee isolation.

## Consequences

- Rootless execution reduces host privilege risk and fits single-user local installs.
- Podman is required for the strongest isolation and for container-backed tests. CI without rootless Podman cannot run those tests; this must be reported.
- Podman and Docker flags differ. The adapter contract must normalize limits and mounts, and tests need runtime-specific cases.
- Offline users must pre-load images. Image digest pinning and local verification matter.
- Local subprocess remains necessary for some development tools but is visibly weaker.
- Kernel or runtime vulnerabilities can still break containment.

## Alternatives considered

- **Docker daemon only:** rejected as the default. A root daemon gives wider host access and may not be installed.
- **No containers, only subprocesses:** rejected. Subprocesses give much weaker file, network, and resource isolation for untrusted tools.
- **Apptainer first:** deferred to an HPC use case.
- **Building a custom sandbox runtime:** rejected. Use established runtimes.

## Review triggers

- Rootless Podman cannot run on a target platform or enforce required limits.
- An HPC/Apptainer requirement appears.
- Windows or macOS packaging requires a different runtime strategy.
- A security test shows the execution boundary does not apply required controls.
