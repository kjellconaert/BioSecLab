# Security Threat Model

- **Date:** 2026-12-22
- **Scope:** BioSecLab v0.1 local, single-user, single-node deployment and its modules
- **Related documents:** [architecture overview](../architecture/overview.md), [scope](../scope.md), [ADRs](../adr/README.md), [limitations](../limitations.md)

## 1. Status of controls

This threat model covers the v0.1.0rc1 implementation. Each threat in Section 5
lists the **controls** present in the code and the **residual risk** that remains
after those controls. Controls are covered by automated tests in `tests/`,
including `tests/test_security_hardening.py` and `tests/test_robustness.py`.

Implemented control areas:

- **Foundation:** loopback-only API binding with full settings validation,
  Pydantic boundary validation, configurable API request-body limit and bounded
  job queue, durable jobs with cooperative cancellation and interrupted-job
  recovery, append-only audit events with secret redaction, redaction of job
  parameters/results/errors and captured tool output, strict plugin manifest
  validation with permission-expansion rejection, allow-listed local subprocess
  execution with timeouts, output caps, and symlink-safe workspace cleanup, and
  hardened rootless Podman argv construction (network disabled, read-only root,
  non-root user, dropped capabilities, limits, digest-pinned image, no pull).
- **BioFile Sentinel:** streaming bounded intake that rejects symlinks,
  directories, and oversized files; immutable digest-named quarantine storage
  with mode `0400` and separate working/approved/exports namespaces; safe
  display-filename sanitization that never controls storage paths; no execution
  of imported content during intake or analysis; bounded in-memory archive
  inspection for ZIP/TAR/gzip/bzip2/xz with path traversal, absolute path, link,
  duplicate name, special file, entry-count (including ZIP declared-entry
  precheck), nesting depth, expanded size, compression ratio, malformed
  archive, and corrupt/truncated compression findings; content-first
  identification with extension mismatch reporting; bounded built-in parsers
  for FASTQ, FASTA, VCF, and BAM; optional allow-listed external adapters
  through the execution boundary with captured tool identity, version,
  configuration, exit status, runtime, redacted excerpts, cleanup state, and
  evidence references; differential parser comparison with declared
  shared-dependency assessment and review-not-vulnerability wording;
  stable-coded categorized findings; JSON reports and escaped HTML reports with
  a strict CSP header; and audit events for intake and analysis.
- **Workflow Assurance and Airgap Scientific Gate:** read-only
  Nextflow/Snakemake adapters that reject symlinks and unsafe path components
  (NUL, backslash, absolute, `..`) and enforce file-count/file-size limits;
  redaction of imported metadata/config/log excerpts and import/export context
  before storage, fingerprints, manifests, or audit; explicit missing/inferred
  flags and `NOT_ASSESSED` reproducibility statements; a provenance graph with
  inferred edges marked; Gate intake that keeps bytes quarantined until policy
  evaluation and explicit human decision; versioned JSON policies with
  mandatory missing/error/not-run/failure escalation and fixed outcome
  precedence; approval binding artifact digest, policy fingerprint/version,
  decision fields, and a canonical digest of persisted non-Gate evidence and
  findings; invalidation on quarantine/approved byte mismatch, artifact record
  digest change, policy content change, decision mismatch, or evidence/finding
  change; separate `approved` and `exports` CAS namespaces; export records
  listing exactly the six bundle files with hashes and sizes; private signing
  keys referenced only by path outside the database and omitted from manifests,
  API/CLI responses, and logs; OpenSSL CMS detached signatures via argument
  arrays with fixed environment, timeouts, and temporary workspaces; in-toto
  Statement v1 artifact claim; local trust-root verification; and a `gate
  verify` command that runs without creating or reading the database.
- **Pipeline Chaos Lab and LabRange:** synthetic-only target/mode validation; an
  immutable LabRange fixture catalogue verified before and after every
  experiment (manifest validation, sizes, SHA-256 digests, path containment,
  symlink rejection, unlisted-file detection); disposable per-experiment
  staging copies with one scripted fault per run and separate clean
  baseline/recovery copies; comparison of exit status, redacted logs, output
  existence/hashes, synthetic metrics, resource use, error codes, and recovery;
  persisted seed, scenario version, environment, limits, differences, cleanup
  outcome, evidence, and audit events; a dedicated trusted local Python token;
  shared rootless Podman configuration requiring a digest-pinned image matching
  the allow-list, with no network, non-root user, read-only mounts, and limits;
  bounded output capture and process-group cleanup on timeout/cancellation; and
  a file-backed fail-closed kill switch that treats malformed, oversized,
  unreadable, or symlinked state as active, blocks new runs, and cancels active
  child processes. Tests prove original fixture digests remain unchanged, fixed
  seeds repeat comparison results, all eight scenarios pass end-to-end, cleanup
  removes disposable workspaces, external cancellation records an interrupted
  cleaned experiment, and the kill switch blocks runs.
- **Web workbench:** the UI talks only to same-origin `/api/v1` routes, so
  validation, workflow, policy, and experiment logic stay in the backend; React
  escapes all API text and JSON is rendered as text; raw artifact/workflow
  metadata contexts, import/export contexts, storage keys, host-like paths, and
  sample-like labels are hidden or redacted in UI views by default; private
  keys and secrets are never requested, displayed, or embedded in exports;
  dashboard counts are separate record tallies, never a single security score;
  statuses are distinguished by text, symbol, colour, border, and description;
  approval is explicit and approval/export controls are disabled until backend
  state permits them; job progress and cancellation use backend job records;
  and stored report export uses the same service layer as existing reports. The
  served workbench sends a strict Content-Security-Policy (`script-src 'self'`,
  no inline scripts: the theme bootstrap is the local `/theme-init.js`), API
  responses send `Cache-Control: no-store`, and every HTTP response sends
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, and a restrictive `Permissions-Policy`. The
  FastAPI Swagger UI at `/api/docs` is disabled because it loads CDN assets;
  the OpenAPI schema remains at `/api/v1/openapi.json`.
- **Reporting and evidence export:** report envelopes with schema/template
  versions and complete metadata (artifact digests, tool/plugin versions,
  configuration/policy versions, stored-evidence timestamps, result state,
  evidence references, limitations); deterministic JSON and escaped static HTML
  with a strict CSP meta tag and CSP/nosniff headers on API responses; committed
  versioned JSON Schemas checked against models in tests and standard-library
  example validation that does not import BioSecLab; portable bundles with a
  manifest written last, atomic staging, safe relative path checks, symlink
  rejection, unlisted/missing/duplicate file detection, and SHA-256 plus size
  verification for every listed file; duplicate artifact digests sharing one
  file and original artifacts copied only on explicit selection; offline
  verification that does not touch the database or network; CMS detached
  signatures over the manifest and in-toto attestation verified only against
  local trust roots supplied by the verifier, with explicit `NOT_SIGNED`,
  `VALID`, `INVALID`, and `UNVERIFIED_NO_TRUST` states; standards adapters
  scoped to fitting report kinds with semantics notes; and configurable
  redaction (sample IDs, sensitive metadata keys, host paths, environment
  values, custom regexes) applied across JSON, HTML, evidence index, manifests,
  standard files, workflow logs, and Gate manifests, with included original
  artifacts explicitly labelled as unredacted.
- **Hardening and operations:** symlink-safe (`lstat`) cleanup helpers for
  workspaces and working copies; evidence-bundle and Gate export verifiers that
  cap manifest/signature/statement sizes, handle recursive JSON safely, stream
  file hashing, reject traversal/absolute/backslash/NUL paths and symlinks, and
  require no unlisted files; reporting and Gate manifest reads limited to
  8 MiB; local backup and restore with a consistent SQLite snapshot, SHA-256
  manifest, strict member/path/symlink/size/digest validation, staging, atomic
  publish, and non-empty-target refusal; and a read-only `bioseclab doctor`
  preflight that checks the data directory, database migration head, built
  frontend, execution mode and allow-lists, loopback port availability,
  OpenSSL, signing configuration, and optional external tools without changing
  data.

This document separates three things:

- **Controls:** implemented controls listed above. They are not guarantees and
  cover only the current paths.
- **Assumptions and residual risks:** conditions BioSecLab relies on, and risks
  that remain even with the controls in place.

Update this document whenever a new execution path, network path, storage path,
or trust boundary is added.

## 2. Core security position

1. **Imported content is data, never code.** BioSecLab never executes an imported file, script, installer, macro, workflow entry point, or container entry point during file intake.
2. **No proof of safety.** A pass or a clean scan means selected checks met defined criteria. It does not prove a file, workflow, package, or container is safe, scientifically valid, or compliant. "No finding" is not "safe".
3. **Containers alone do not guarantee isolation.** Rootless containers are one defence layer. Kernel, runtime, and configuration weaknesses can break containment. Isolation must also rely on least privilege, no network by default, read-only mounts, resource limits, separate disposable copies, and host-level care.
4. **Fail visibly, not silently.** Missing tools, unsupported formats, timeouts, and crashes produce `NOT_RUN` or `ERROR`, never `PASS`.
5. **Evidence is immutable and attributable.** Results bind to artifact digests, tool versions, configuration, policy versions, and timestamps. Missing evidence is shown as missing.
6. **Local and offline by default.** No telemetry, remote upload, or external service call is needed for normal operation. Research data, sample metadata, logs, and file contents stay local.
7. **Least privilege for the operator account.** BioSecLab runs as a normal user. Rootless Podman is preferred. Host configuration is never changed by BioSecLab.

## 3. Assets

| Asset | Why it matters |
|---|---|
| Original research data and workflow repositories | Must stay unmodified and confidential. Integrity loss invalidates results. |
| Evidence records, findings, reports, audit events | Used to decide whether data or software is admitted. Tampering hides risk. |
| Policies, approvals, manifests, export records, signatures | Govern what enters or leaves a restricted environment. |
| Signing keys, trust roots, secret values | Misuse enables forged approvals or secret disclosure. |
| Host files, workstation configuration, local credentials | Compromise affects more than BioSecLab. |
| Toolchain and containers | Vulnerable or tampered components can undermine all checks. |
| Availability of the workbench | Long jobs and analyses must not exhaust the host. |
| Reputation of results | Users must not over-trust a check result. |

## 4. Actors and trust boundaries

### Actors

- **Local operator (trusted in v0.1):** the single OS user who installs, configures, and runs BioSecLab. This person makes approval decisions and manages keys.
- **Supplier of untrusted content:** anyone or anything that produced an imported file, archive, workflow repository, workflow report, log, container image, or plugin. The supplier may be careless or malicious.
- **Compromised upstream dependency or tool:** an installed parser, validator, scanner, container image, or Python/npm package that contains a vulnerability or malicious code.
- **Network attacker (only if exposure occurs):** someone who can reach the local web interface or a tool's network connection if defaults are misconfigured.
- **Local attacker on the same OS account (out of scope for v0.1):** anything already running as the operator can read the data directory, database, and API. Single-user mode does not defend against this.

### Trust boundaries and data flows

```mermaid
flowchart LR
  OP["Local operator"] -->|"B1 loopback API / local CLI"| BE["BioSecLab backend<br/>(trusted code)"]
  UNT["Untrusted files, archives,<br/>workflow outputs, logs"] -->|"B2 intake copy"| Q["Quarantine CAS<br/>(untrusted content, immutable)"]
  Q -->|"B3 read-only copy"| EXEC["Execution boundary<br/>rootless container or allow-listed process"]
  EXT["External tools and parsers"] -->|"B4 started by BioSecLab"| EXEC
  EXEC -->|"B5 structured output<br/>parsed defensively"| BE
  BE -->|"B6 metadata only"| DB[("Database<br/>trusted records")]
  BE -->|"B7 redacted export"| OUT["Manifest, reports,<br/>portable evidence bundle"]
  OUT -->|"B8 offline verification"| VER["External reviewer"]
  KEY["Signing keys and trust roots<br/>(outside database)"] -->|"B9 explicit use"| SIGN["Signer / verifier tool"]
  BE --> SIGN
  UNT -->|"B10 read-only import"| BE
```

| Boundary | What crosses it | Main concern |
|---|---|---|
| B1 | Operator requests and responses | Loopback-only exposure, input validation, no secret exposure in UI or logs |
| B2 | Untrusted bytes into quarantine | Safe copying, size limits, path and name handling, no execution |
| B3 | Quarantined or copied bytes to tools | Read-only input, disposable workspace, resource limits, no network |
| B4 | External tools to execution boundary | Compromised tool, parser crash, malicious output, resource use |
| B5 | Tool output back to backend | Malformed output, huge output, untrusted text, injection into reports |
| B6 | Backend to database and CAS | Immutability, integrity binding to digests, no secret storage |
| B7 | Reports and bundles out of the system | Redaction, digest binding, manifest accuracy, HTML escaping |
| B8 | Bundle to independent verifier | Tampering in transit or storage, trust root distribution, unclear verification limits |
| B9 | Keys and signing tools | Key theft, wrong key, signing changed content, exposing key material |
| B10 | Workflow repositories, reports, logs into assurance import | Parsing untrusted content, secret redaction, no workflow execution |

## 5. Threats, controls, assumptions, and residual risks

For every threat below, **Controls** lists the controls present in v0.1.0rc1. **Residual risk** remains after those controls are in place.

### T1. Untrusted scientific files and malformed content

**Attack path:** A crafted FASTQ, FASTA, VCF, BAM, compressed file, or polyglot file exploits a parser bug, triggers excessive memory use, hides content behind a false extension, or carries active content such as scripts or macros. A user may also trust a file because its extension or a scan result looks harmless.

- **Controls:** Copy to quarantine and hash without executing. Identify type with extension, magic bytes, and content clues; report mismatches. Use bounded streaming reads and size limits. Run external validators on read-only copies through the execution boundary with timeouts and resource limits. Keep integrity findings, format validity, scientific plausibility, and security findings distinct. Report unsupported formats as `NOT_RUN` or `NEEDS_REVIEW`. Escape untrusted values in HTML and JSON reports.
- **Assumptions:** The host filesystem and OS are not compromised. External parsers are installed by the operator from trusted sources and kept updated.
- **Residual risk:** Parser zero-days can crash or compromise a parser process or container. Statistical or semantic checks catch only defined defects. A well-formed malicious payload can still pass format checks. `PASS` does not mean safe.

### T2. Path traversal and archive bombs

**Attack path:** An archive contains entries with `../` paths, absolute paths, symlinks, hard links, device files, deeply nested archives, many entries, huge expanded size, or very high compression ratios. Extraction overwrites host files, escapes quarantine, fills disk, or exhausts CPU and memory.

- **Controls:** Inspect archives before extraction. Enforce limits on nesting depth, entry count, expanded size, per-entry size, and compression ratio. Reject or flag absolute paths, `..` components, symlinks, hard links, special files, and duplicate normalized names. Resolve and check every target path against the workspace root. Do not follow links outside the workspace. Extract only to a disposable workspace when extraction is required, with limits and read-only source mount. Never execute archived content. Test with synthetic traversal and archive-bomb fixtures.
- **Assumptions:** Archive parsing libraries themselves are reasonably patched. Limits are configured low enough for the host.
- **Residual risk:** Parser bugs in archive libraries can still cause memory or CPU exhaustion. Complex archive formats (nested compression, unusual headers) may not be fully covered. Limit handling can break legitimate large research archives.

### T3. Compromised or vulnerable parsers and validators

**Attack path:** An external validator, parser, or scanner has a vulnerability, is trojanized, or is replaced by a different version. It returns forged or misleading results, reads data it should not, or writes outside its workspace.

- **Controls:** Run external tools out-of-process or in rootless containers; never import untrusted tool code into the backend. Use explicit executable allow-lists and argument arrays. Record executable identity, version, configuration, exit status, runtime, and digest where applicable. Run with isolated temporary workspace, read-only input, non-root user, no network by default, and timeouts and resource limits. Validate tool output before storing it. Keep tool execution separate from evidence acceptance: output is a claim from that tool, not a fact. Differential comparison documents shared parser libraries.
- **Assumptions:** The operator trusts the tools they explicitly install, but not the files those tools process. Container images are pulled from controlled sources and pinned.
- **Residual risk:** A compromised tool can produce plausible but wrong results within its allowed permissions. Container breakout is possible after a kernel or runtime exploit. A tool may read any data mounted into its workspace. Supply-chain compromise of a trusted tool is not fully detectable.

### T4. Unsafe workflow repositories and imported workflow evidence

**Attack path:** A workflow repository, Nextflow/Snakemake config, or report contains code or expressions that execute when parsed, path references that read other files, or secrets embedded in parameters, logs, or environment dumps. Importing reports or logs could trigger a parser bug or pull secrets into evidence.

- **Controls:** Workflow Assurance is read-only and does not execute workflow code, Groovy, Python, shell steps, or containers from the workflow. Parse reports, logs, and metadata defensively with size limits. Treat all imported text as untrusted data. Redact secrets and sensitive parameters from configuration and parameter fingerprints; store fingerprints, not raw secrets. Do not include raw environment dumps or sample identifiers by default. Mark missing or inferred fields explicitly.
- **Assumptions:** The operator supplies workflow evidence from a run they already performed and trust as data.
- **Residual risk:** Secret values can appear in unexpected places in free-text logs or reports and evade redaction patterns. Malformed inputs can crash import parsers. Provenance evidence describes claims in imported files; it cannot prove those claims are true. A workflow repository can still contain malicious code that runs when the user runs it outside BioSecLab.

### T5. Malicious plugins

**Attack path:** A plugin manifest claims harmless capabilities while the plugin reads host files, opens network connections, runs shell commands, or escalates permissions. A plugin can spoof identity or version, or run arbitrary code when loaded.

- **Controls:** Validate plugin manifests strictly against a versioned schema. Require declared ID, semantic version, contract version, capability, supported formats, input/output schema versions, executable or container reference, immutable digest where containerized, permissions, network requirement, resource limits, trust level, and provenance. Reject arbitrary shell strings. Never allow silent permission expansion. Built-in trusted plugins ship with BioSecLab; untrusted or locally installed third-party plugin code runs out-of-process through the execution boundary with declared limits. Do not load plugin code merely by registering it.
- **Assumptions:** v0.1 ships only built-in plugins or explicitly installed local manifests reviewed by the operator. There is no plugin marketplace.
- **Residual risk:** A plugin granted broad permissions can misuse them within its sandbox. Out-of-process execution reduces but does not eliminate host risk. Users may misjudge trust levels.

### T6. Dependency and container tampering

**Attack path:** A Python or npm dependency is typosquatted or compromised. A container image tag changes contents after review. A registry or mirror serves a modified image. A clean vulnerability scan is treated as proof of trustworthiness.

- **Controls:** Reproducible lockfiles and pinned dependency versions. Pin container images by digest, not mutable tags. Record image references and digests as evidence. Use rootless Podman, non-root container users, no network by default, and read-only mounts. Run dependency and container vulnerability scans in CI, with results recorded honestly. Generate an SBOM for BioSecLab itself and allow SBOM adapters where semantics fit. Verify digests before use in isolated execution.
- **Assumptions:** The operator obtains packages, images, and updates from sources they trust. Offline signature or trust-root material is managed by the administrator.
- **Residual risk:** A clean scan does not prove absence of vulnerabilities. Lockfiles do not stop a compromised package before pinning. Registry or mirror compromise and compromised maintainer accounts remain possible. Trusted updater and registry compromise are not solved by BioSecLab. Offline vulnerability database updates are a later feature.

### T7. Command injection

**Attack path:** Malicious filenames, metadata, sample names, parameter values, or tool output are inserted into a shell command, causing unintended commands to run.

- **Controls:** No shell string concatenation anywhere. Use executable allow-lists and explicit argument arrays with `shell=False` process creation. Validate arguments at boundaries. Do not pass user filenames as storage paths or command fragments. Prefer `--` separators and argument forms that do not interpret leading dashes as options where tools allow. Treat all tool stdout/stderr as untrusted text. Add command-injection tests with synthetic hostile names and values.
- **Assumptions:** External tools handle argument values safely and do not themselves invoke a shell with user values.
- **Residual risk:** A vulnerable external tool may interpret an argument as code or an option (for example, an expression language or output path option). Argument injection into poorly designed tools remains possible. BioSecLab can mitigate but not fix third-party tool behaviour.

### T8. Resource exhaustion

**Attack path:** Huge files, compressed data bombs, fork bombs, runaway tools, unbounded logs, too many concurrent jobs, or disk filling output cause denial of service on the workstation or container host.

- **Controls:** Configurable ingest size limits. Bounded archive inspection limits. Bounded concurrency in the job manager. Per-tool and per-container CPU, memory, PID, wall-clock timeout, and output size limits where available. Process-group cleanup on timeout, failure, cancellation, and shutdown. Stream and cap stdout/stderr capture. Separate disposable workspace per job and cleanup after completion. Health and log retention limits.
- **Assumptions:** The host has enough memory and disk for the configured limits and concurrency. Rootless Podman and cgroups enforce limits where supported.
- **Residual risk:** Kernel or runtime limits can fail or be bypassed. Log flooding and disk exhaustion can still occur from permitted output sizes. A local user can always consume their own resources outside BioSecLab. Limits may reject legitimate large datasets; these must be configurable and visible.

### T9. Accidental network access

**Attack path:** An external tool, container image, workflow step, plugin, report renderer, or frontend asset contacts a remote host and leaks data or pulls untrusted content. A misconfigured service binds to all interfaces.

- **Controls:** No telemetry or remote calls in BioSecLab. Bind the backend API to `127.0.0.1` by default. Containers run with no network by default (`--network=none`). Tools run without network unless a plugin manifest explicitly declares a need and the operator enables it. Do not fetch images or updates silently during intake or analysis. Self-host frontend assets with no external CDN. Test that default flows work offline. Document any optional network-dependent feature clearly.
- **Assumptions:** Installed tools are obtained beforehand. The host firewall and network configuration are outside BioSecLab control.
- **Residual risk:** A local process or tool run outside the sandbox can use the network. Kernel or runtime misconfiguration can expose container networking. Future features that need network access (for example vulnerability database updates) add risk and need separate controls. Web browser extensions or the user's browser may contact external hosts when viewing reports.

### T10. Secret leakage

**Attack path:** Access tokens, private keys, credentials, sensitive sample identifiers, or host paths appear in configuration captures, job logs, error messages, reports, evidence records, SBOMs, manifests, audit events, or the web UI.

- **Controls:** Store secrets separately from the repository and database. Never place secrets or raw sensitive sample metadata in logs, reports, SBOMs, provenance records, audit events, or job errors. Redact parameters, environment values, and configured sensitive fields before storage. Use fingerprints instead of raw secrets. Keep private signing keys outside the database and never expose key material in the UI. Redact host paths and sample identifiers by default in UI and exports. Test redaction across logs, JSON, HTML, manifests, and export archives.
- **Assumptions:** The operator does not put secrets into imported file content and protects the local data directory. Private keys are protected by administrator-controlled file permissions.
- **Residual risk:** Redaction is pattern-based and can miss novel secret formats or secrets embedded in free text or binary data. Local files, SQLite databases, and backups are not encrypted by BioSecLab in v0.1; OS disk encryption is an administrator responsibility. A user with access to the operator account can read stored data.

### T11. Unauthorised approval, export, or manifest tampering

**Attack path:** An approval is reused after the artifact changes. Someone forges an approval, edits a manifest or export bundle, replaces a file, swaps a signature, or misuses a signing key. A policy passes because a mandatory check was missing or errored. A single-user system lets any local process call the approval endpoint if the API is exposed.

- **Controls:** Bind approval to exact artifact digest, policy version, and evidence record versions. Reject or invalidate approval if the digest or evidence changes. Require an explicit human action; never auto-approve. Mandatory checks that are missing, errored, or `NOT_RUN` cannot satisfy a policy rule. Record policy decisions and approvals in append-only audit events with actor identity available in single-user mode. Generate manifests from stored evidence with digest, size, tool versions, timestamps, policy version, decision, approver, and context. Verify all bundle digests offline. Use established offline-capable signing tools and local trust roots; never invent a proprietary signature. Keep keys outside the database. Test altered bundles, wrong keys, altered manifests, and changed digests after approval.
- **Assumptions:** v0.1 is single-user and unauthenticated on loopback. The operator's OS account and signing keys are not compromised. Trust roots are exchanged out of band by administrators.
- **Residual risk:** Loopback-only single-user mode has no real user authentication or authorization; any code running as the operator can approve or export. There is no multi-person approval or RBAC in v0.1. A valid signature proves only a relationship to a key under a trust model; it does not prove content is benign, accurate, or approved for a purpose. Approved export content can be copied freely after export. Key loss, theft, and trust-root distribution remain administrator risks.

### T12. Malicious content in reports and the web interface

**Attack path:** Untrusted filenames, metadata, log lines, or tool output include HTML, script, or template payloads. The HTML report or web UI renders them and executes active content in the operator's browser, or tricks the operator with misleading labels.

- **Controls:** Escape all untrusted values in server-rendered and client-rendered HTML. Avoid inserting raw HTML from evidence. Use a strict Content Security Policy for the local UI and reports where practical: the served workbench enforces `default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` with all scripts loaded from local files, and report HTML routes keep their own strict CSP with `nosniff` and `no-referrer` headers. Disable the Swagger UI CDN page. Show result states with text, not only colour. Never show a single "secure" score. Render limitations and missing checks next to outcomes.
- **Assumptions:** The operator uses a current browser. Generated HTML reports are opened locally from trusted files.
- **Residual risk:** Browser or rendering-library vulnerabilities can still be triggered. A user can still misread a `PASS` as proof of safety. Reports copied to other machines carry their own trust and rendering risks.

### T13. Isolation escape from execution boundary

**Attack path:** A malicious tool or container exploits the kernel, container runtime, or misconfiguration to read or modify host files, reach the network, or persist after the job.

- **Controls:** Rootless Podman with non-root container user, no network by default, read-only mounts where possible, dropped capabilities where practical, seccomp/AppArmor/SELinux where available, resource limits, disposable workspaces, process-group cleanup, pinned image digests, and no host sockets mounted. A local subprocess backend is limited to explicitly trusted development tools, and its weaker isolation is shown in evidence and docs.
- **Assumptions:** The host OS, kernel, and container runtime are patched and trusted. The operator does not grant extra privileges to containers. BioSecLab runs as a non-root user.
- **Residual risk:** Container isolation is not complete. Shared-kernel attack surface, runtime vulnerabilities, and misconfiguration can allow escape. Rootless mode reduces impact but does not remove it. Persistence inside writable mounts must be prevented by using disposable workspaces and avoiding host mounts. BioSecLab cannot defend against a compromised host account or kernel.

## 6. Control summary by capability

| Capability | Security controls | Threats addressed |
|---|---|---|
| Foundation | Loopback binding, input validation, executable allow-list, argument arrays, timeouts, workspace isolation, process cleanup, output capture limits and redaction, plugin manifest validation, out-of-process untrusted plugins, job concurrency limits, append-only audit events, no-secret logging baseline, `.gitignore` for local data and secrets, health endpoint | T3, T5, T7, T8, T9, T10 |
| BioFile Sentinel | Quarantine copy and hashing, size limits, safe filename and path handling, bounded archive inspection, type mismatch detection, read-only copies, explicit result states, report escaping, redaction hooks | T1, T2, T3, T7, T8, T10, T12 |
| Workflow Assurance and Gate | Read-only workflow evidence import, secret redaction in parameter/config fingerprints, versioned policy evaluation, fail-closed mandatory checks, digest-bound approval, portable manifests, offline signing and verification with external tools, keys outside the database | T4, T10, T11 |
| Pipeline Chaos Lab and LabRange | Disposable copies only, synthetic-default targets, deterministic seeds, resource budgets, no-network containers, cleanup and kill switch, original-unchanged tests | T3, T8, T9, T13 |
| Web workbench | Backend-only business logic, same-origin API client, hidden raw metadata/contexts and host-like paths, display redaction, explicit status display with no security score, safe cancellation, no secret or key exposure in UI, accessible labels and honest limitations presentation | T8, T10, T12 |
| Reporting and evidence export | Deterministic JSON source of truth, HTML reports with escaping/CSP, versioned schemas and examples, portable bundle manifest/digest verification, offline verifier with local trust roots and explicit signature states, configurable redaction across reports/manifests/standards/logs, standards adapters used within scope | T10, T11, T12 |
| Hardening, operations, and release | Adversarial synthetic security tests, clean install and upgrade tests, dependency scans and SBOM, performance and back-pressure baselines, documented limitations | All |

## 7. Key assumptions for v0.1

1. **Single trusted operator.** One OS user controls the backend, CLI, data directory, database, keys, and approval decisions. There is no multi-user isolation, authentication layer, or RBAC. Binding to `127.0.0.1` limits remote exposure, but any local process under this account can use the API.
2. **Trusted host platform.** The OS, kernel, container runtime, Python runtime, and installed validators are obtained and patched by the operator or administrator. Host compromise is out of scope.
3. **Rootless execution.** BioSecLab runs as non-root. Rootless Podman is preferred. The local subprocess execution backend has weaker isolation and is used only where explicitly allowed.
4. **Tool provenance is operator-managed.** The operator installs tools and containers from sources they trust. BioSecLab records versions and digests; it does not certify the tool supplier.
5. **Offline default.** Installation and setup happen with local access. Normal operation requires no internet. No research data leaves the host.
6. **Administrator key management.** Signing key generation, storage, backup, rotation, revocation, and trust-root distribution are administrator responsibilities and outside the application database.
7. **Synthetic test data.** Tests, demos, and LabRange use synthetic fixtures only. Real research data is not committed or shared.

## 8. Residual risks to keep visible

- **No complete isolation.** Containers and subprocess sandboxes reduce risk but do not guarantee it.
- **No proof of safety or scientific correctness.** Passing checks and valid signatures are limited evidence.
- **Parser and tool vulnerabilities.** Zero-days and logic flaws in third-party tools can still cause harm or wrong results.
- **No authentication in v0.1.** Any local process under the operator account can act as the approver.
- **Local data is not encrypted by BioSecLab.** Disk encryption, file permissions, backups, and key protection are administrator responsibilities.
- **Redaction can miss secrets.** Free-text and unexpected formats can leak sensitive values.
- **Trust roots and signing tools are out of scope for secure distribution.** Verification depends on how public keys are exchanged and trusted.
- **Supply chain of BioSecLab itself.** Its Python and npm dependencies and CI runners can be compromised. Lockfiles and scans reduce risk only partly.
- **Denial of service.** A local user or permitted tool can still consume host resources up to configured limits.
- **Operator misinterpretation.** UI and reports must show limitations, missing checks, and uncertainty. No design fully prevents over-trust.
- **No secure erase.** Deleting files or containers does not guarantee erasure on modern storage.

## 9. Review triggers

Review and update this threat model when any of these happens:

- a new intake format, archive type, parser, or external tool adapter is added;
- a new execution backend, mount type, network path, or plugin source is added;
- approval, signing, export, or trust-root handling changes;
- multi-user access, remote workers, PostgreSQL shared deployment, or network exposure is introduced;
- a security test finds a new failure mode;
- before the v0.1 release and before any public launch.

## 10. Cross-platform notes

- **Windows portable package:** the local backend is the only supported
  execution mode. The Podman backend fails closed on Windows. Signed Gate
  export depends on an external OpenSSL installation. Windows process cleanup
  uses `taskkill /T /F`; executable allow-list validators accept Windows paths
  with spaces while rejecting shell metacharacters, control characters, and
  `..` segments. OpenSSL is resolved from the standard Windows install
  locations when it is not on `PATH`. The Windows x64 portable package and
  launcher were smoke-tested on Windows 11 x64.
- **Desktop launcher, window, and native picker:** the launcher binds only to
  loopback, selects a free port, stores data in a per-user directory, and
  opens the workbench in a native window (`pywebview`/WebView2), a standalone
  Chromium/Edge app window, or the default browser. It adds no authentication,
  encryption, or code signing. The path-picker endpoint accepts only loopback
  clients and same-origin requests (Origin/Host and `Sec-Fetch-Site` checks),
  allows one dialog at a time, returns only the selected path, and never lists
  files or directories.
- **macOS app bundle:** built by `packaging/macos/build-app.sh` from a
  `uv`-managed CPython runtime and the wheel; ad-hoc signed by default, with
  optional Developer ID signing and notarization when paid credentials are
  supplied. Not yet executed on macOS hardware in the release environment;
  the build and smoke test run in GitHub Actions.
- **AppImage:** mounts or extract-and-run directories are local files under the
  operator account; the same single-user trust assumptions apply.
- **Unsigned release binaries:** Windows code signing and Apple Developer ID
  signing/notarization require paid certificates or accounts, so the release
  files are unsigned or ad-hoc signed only. Users must verify SHA-256
  checksums and trust the download source.
- **Error handling:** API validation/HTTP errors return structured JSON
  without echoing input, and the UI shows visible alerts. These are usability
  and fail-closed response improvements, not a security boundary.
- **Dependency scans:** `pip-audit` on the runtime and full locked
  requirement sets and `bun audit` on the frontend (226 packages) found no
  known vulnerabilities at scan time (2026-12-22); Bandit found no
  high-severity issue. These scans do not prove the absence of vulnerabilities
  and do not replace review of new code, Windows runtime testing, macOS
  testing, container image scanning, or a penetration test.
