# ADR 0006: Versioned plugin contract with an out-of-process boundary

- **Status:** Accepted (design baseline)
- **Date:** 2026-12-19

## Context

BioSecLab must wrap validators, parsers, scanners, workflow adapters, fault scenarios, exporters, and signers without hard-coding every tool. Some plugins are built by the project; others may be installed locally later. Loading third-party code into the backend process would give it full access to the database, filesystem, and keys. Plugins must declare what they need and must not expand permissions silently.

## Decision

1. Define a versioned **plugin manifest** and **contract**. A manifest declares at least: stable plugin ID, semantic version, contract version, capabilities, supported formats or workflows and versions, input and configuration schema, output schema version, executable or container reference with immutable digest where applicable, required permissions, network requirement, CPU/memory/time limits, trust level (built-in or locally installed), and provenance such as source repository and release identifier.
2. Validate manifests strictly against a versioned schema. Reject unknown required capabilities, arbitrary shell command strings, missing digests for containerized execution, and permission expansion.
3. Built-in plugins ship with BioSecLab and are reviewed as part of the codebase. They may use shared core libraries for pure logic. Any built-in adapter that invokes an external tool or untrusted content still goes through the execution boundary.
4. **Untrusted or third-party plugins always run out-of-process** through the execution boundary:
   - as an allow-listed local process with argument arrays and limits, or
   - as a rootless container with pinned digest, no network by default, and declared mounts and limits.
5. Registering or discovering a plugin only reads and validates its manifest. It never executes plugin code. Execution happens only when a job explicitly uses the plugin with allowed inputs and configuration.
6. Plugins return structured results that BioSecLab validates and normalizes into findings and evidence. A plugin cannot write the database directly, bypass result-state rules, or approve artifacts.
7. Version the plugin contract and every plugin's output schema. New contract versions are additive where possible; breaking changes require a new contract version and an explicit compatibility rule.

## Consequences

- A malicious or buggy plugin has less access to the backend process and its secrets.
- Process and container boundaries add startup cost, serialization, and versioning overhead.
- Local plugin installation must be explicit. v0.1 has no marketplace or registry.
- Built-in plugins still need care because they share the trusted codebase.
- Isolation is not complete; see the threat model.

## Alternatives considered

- **In-process Python entry points for all plugins:** rejected for untrusted plugins because of host and database access.
- **Subprocess or container for every plugin, including pure built-in functions:** rejected for unnecessary overhead on trusted internal logic. Built-in external-tool adapters already use the execution boundary.
- **Container-only plugins from day one:** deferred. Local subprocess execution with the execution boundary is enough for the first built-in development adapters, and container support is the preferred path for untrusted code.

## Review triggers

- A plugin SDK, signing scheme, or marketplace is considered.
- A new capability type needs permissions not covered by the manifest.
- Measured overhead of out-of-process plugins becomes a problem.
- A plugin needs direct access to database, network, or host resources.
