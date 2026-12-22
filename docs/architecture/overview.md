# Architecture Overview

- **Status:** Implemented design baseline for v0.1.0rc1
- **Date:** 2026-12-21
- **Related documents:** [ADRs](../adr/README.md), [threat model](../security/threat-model.md), [scope](../scope.md)

## 1. Goals and constraints

1. **Local-first and offline by default.** No telemetry, no remote upload, and no cloud dependency. The workbench must work offline after installation and setup.
2. **Modular monolith.** One backend deployable and one database. Clear internal package boundaries. No microservices, Redis, message bus, or Kubernetes in v0.1.
3. **Assurance layer, not a workflow manager.** BioSecLab reads workflow evidence and coordinates existing validators, scanners, parsers, and signing tools. It does not schedule or replace Nextflow, Snakemake, Galaxy, or CWL/WDL engines.
4. **Untrusted inputs.** Scientific files, archives, workflow repositories, workflow reports, container images, and third-party plugins are untrusted. Imported content is never executed during intake.
5. **Evidence first.** Every check records what was checked, on which immutable digest, with which tool and version, under which configuration and limits, and with which result state (`PASS`, `WARNING`, `FAIL`, `ERROR`, `NOT_RUN`, `NEEDS_REVIEW`). Missing or failed checks never become a pass.
6. **Versioned boundaries.** API, database, plugin contract, and evidence schemas are versioned from the first implementation.
7. **Separation for later.** Module logic depends on shared interfaces, not on transport or storage details. Modules can be separated later without rewriting business logic.

## 2. System context

BioSecLab runs on one workstation or local server under one operating-system user in v0.1. The operator uses both a web interface and a CLI. Both use the same backend service layer. External scientific tools and containers are invoked as isolated child processes or containers. BioSecLab records evidence about them but does not own their behaviour.

```mermaid
flowchart LR
  Operator["Local operator"] --> UI["Web UI<br/>React + TypeScript + Vite"]
  Operator --> CLI["CLI<br/>Typer"]
  UI -->|"HTTP on loopback<br/>/api/v1"| API["FastAPI backend"]
  CLI -->|"in-process service calls"| SVC["Shared service and domain layer"]
  API --> SVC
  SVC --> EXT["External tools and workflow managers<br/>read-only outputs or isolated execution"]
```

## 3. Component diagram

```mermaid
flowchart TB
  subgraph Experience["Experience layer (local)"]
    UI["Web UI<br/>React + TypeScript + Vite"]
    CLI["CLI<br/>Typer"]
  end

  subgraph Backend["BioSecLab backend process (modular monolith)"]
    API["API<br/>FastAPI, OpenAPI, /api/v1"]
    subgraph Modules["Capability modules"]
      SEN["BioFile Sentinel"]
      WA["Workflow Assurance"]
      CH["Pipeline Chaos Lab"]
      GATE["Airgap Scientific Gate"]
      LAB["LabRange<br/>synthetic fixtures"]
    end
    SVC["Shared service layer"]
    CORE["Shared core<br/>domain contracts, jobs, audit,<br/>evidence, reporting"]
    PLUG["Plugin registry<br/>versioned manifests"]
    EXEC["Safe execution boundary"]
  end

  subgraph Infra["Local infrastructure"]
    DB[("Relational database<br/>SQLite first, PostgreSQL-ready<br/>metadata, jobs, evidence, audit")]
    CAS[("Local artifact store (CAS)<br/>quarantine, working, approved, exports")]
    TOOLS["Approved external tools and containers<br/>validators, parsers, scanners, signer/verifier"]
    WORK["Disposable workspaces<br/>temporary, bounded, cleaned up"]
  end

  UI --> API
  CLI --> SVC
  API --> SVC
  SVC --> Modules
  Modules --> CORE
  Modules --> PLUG
  CORE --> DB
  CORE --> CAS
  PLUG --> EXEC
  EXEC --> WORK
  EXEC -->|"allow-listed argv or rootless container"| TOOLS
```

The backend is one process for v0.1. The long-running job manager runs inside it, and job state is durable in the database. The CLI runs as a separate local process that imports the same service layer and uses the same database and artifact store. Only one writer should be active on the SQLite database at a time in v0.1; see [ADR 0003](../adr/0003-persistence.md) and [ADR 0005](../adr/0005-job-execution.md).

## 4. Module responsibilities and boundaries

The foundation packages (`domain`, `core`, `plugins`, `execution`, `persistence`, `api`, `cli`) and the modules `modules.sentinel`, `modules.workflow_assurance`, `modules.gate`, `modules.chaos_lab`, `modules.labrange`, and `modules.reporting` are implemented, together with `dashboard.py`, the integrated `frontend/` workbench, committed `schemas/v1/`, and `examples/reports/`.

| Component / package | Responsibility | Must not do |
|---|---|---|
| `domain` | Shared immutable contracts and value types: `Artifact`, `AnalysisRun`, `Job`, `PluginDescriptor`, `Finding`, `EvidenceRecord`, `WorkflowRun`, `ProvenanceEdge`, `PolicyDecision`, `Experiment`, `AuditEvent`, result states, finding codes, schema versions, ID and timestamp types. | Import FastAPI, SQLAlchemy, CLI, or module-specific code. |
| `modules.sentinel` (BioFile Sentinel) | Quarantine intake orchestration, hashing, format identification (extension, magic bytes, content clues), bounded archive inspection, format-aware checks for FASTQ, FASTA, VCF, and BAM, metadata extraction, external validator adapters, differential parser comparison, JSON/HTML findings. | Execute imported files; label disagreement as a vulnerability; call a comparison independent without checking shared parser libraries. |
| `modules.workflow_assurance` | Read-only import of Nextflow and Snakemake run metadata, reports, logs, configuration and parameter fingerprints (secrets redacted), container references and digests, reference data identities, input/output hashes, exit status. Builds relational provenance edges. Marks missing or inferred evidence. | Schedule or run workflows; claim reproducibility from field presence; store raw secrets. |
| `modules.chaos_lab` | Deterministic, versioned fault scenarios against disposable copies of synthetic or explicitly selected test targets. Runs a baseline, applies one fault, runs the faulted copy, compares more than exit status, records seed, environment, budgets, and cleanup outcome. | Modify originals, host config, shared infrastructure, or production workflows; run exploit payloads or malware. |
| `modules.gate` (Airgap Scientific Gate) | Quarantine lifecycle, configurable versioned policy rules, explicit human approval bound to digest and evidence/policy versions, signed manifests, portable export bundles, offline verification, export records. | Auto-approve, auto-execute submitted packages, treat a pass as proof of safety, or store private keys in the database. |
| `modules.labrange` | Small deterministic synthetic fixture catalogue: sample sheet, fake sample IDs, tiny sequence-like records, known-good and labelled faulty variants, manifests with digests, generation method, intended test, expected result, cleanup policy. | Simulate a real LIMS or produce biologically functional harmful material. |
| `modules.reporting` | Unified report envelopes across Sentinel, parser comparison, Workflow Assurance, Chaos Lab, and Gate; deterministic JSON and escaped HTML; versioned JSON Schemas; portable evidence bundles with manifest/digest verification; offline verifier with CMS signatures and local trust roots; configurable redaction; scoped in-toto, CycloneDX, SPDX, RO-Crate, and SARIF projections. | Make HTML the only record; replace internal schemas with poor-fitting external ones; trust a bundle's own certificate; claim a signature proves safety or correctness. |
| `core.jobs` | Durable job lifecycle, states, progress, timestamps, structured errors, cancellation, bounded concurrency, startup recovery. | Depend on a distributed queue. |
| `core.audit` | Append-only audit events for important actions: intake, analysis, policy evaluation, approval, export, plugin changes, configuration changes. Never store secrets or raw sensitive sample metadata. | Allow update or delete through normal service APIs. |
| `plugins` | Manifest schema validation, capability declarations, plugin registry, versioned plugin contracts, local manifest discovery, built-in plugin descriptors. | Execute untrusted plugin code in the API process; accept shell strings; allow silent permission expansion. |
| `execution` | Allow-listed executable resolution, argument arrays, timeouts, resource budgets, isolated temporary workspaces, read-only input mounts, no network by default, structured stdout/stderr capture with redaction, process-group cleanup. Adapters: rootless Podman (preferred), local subprocess (trusted development tools only, weaker isolation made visible), Apptainer (future). | Use `shell=True`, string command concatenation, user filenames as storage paths, or network by default. |
| `persistence` | SQLAlchemy 2 models, repositories, Alembic migrations, SQLite configuration, PostgreSQL-compatible query patterns. | Store large file contents in the database. |
| `adapters` | Thin adapters for external validators/parsers, workflow report formats, signer/verifier tools, and (later) extra execution backends. | Contain product policy or duplicate module logic. |
| `api` | FastAPI application, `/api/v1` routes, Pydantic request/response schemas mapped to/from domain contracts, OpenAPI document, health endpoint, error mapping. | Run external tools directly or bypass the service layer. |
| `cli` | Typer commands for the same use cases as the API. Useful `--help`, actionable errors, machine-readable output where useful. | Reimplement business logic. |
| Frontend (`frontend/`) | Implemented single-page API client with hash routing, dashboard, detail views, job progress, safe cancellation, explicit status display, search/filter/pagination, approval/export/verify flows, display redaction, and persisted light/dark theme tokens. Strict TypeScript. | Call parsers or OS tools; perform validation or policy logic; show a single "secure" score. |

### Module independence

Each module is independently usable through the shared service layer. Sentinel does not require Chaos Lab or Gate. Gate consumes Sentinel findings and Workflow Assurance evidence as optional or mandatory inputs according to policy. LabRange produces fixtures consumed by tests and demos of all modules. Modules communicate through shared contracts and stored evidence records, not through private imports of each other's internals.

## 5. Data flows

### 5.1 Artifact intake and BioFile Sentinel

```mermaid
flowchart LR
  IN["Source file<br/>(untrusted)"] --> Q["Quarantine copy"]
  Q --> H["Streaming SHA-256<br/>and size limit check"]
  H --> A["Artifact record + CAS object<br/>(immutable)"]
  A --> J["Analysis job"]
  J --> ID["Identify type<br/>extension + magic + content"]
  ID --> ARCH["Bounded archive inspection<br/>(list only by default)"]
  ID --> CHK["Format checks and<br/>validator adapters"]
  CHK --> EX["Safe execution boundary<br/>read-only copy"]
  EX --> F["Findings + EvidenceRecords"]
  ARCH --> F
  F --> R["JSON result (source of truth)<br/>HTML report"]
```

1. The operator selects a local file. A size check runs before copying. The file is copied into quarantine storage; the original path is not modified.
2. SHA-256 is computed from the stored bytes (streaming, bounded read). The artifact record stores the digest, size, original display name, timestamps, source context, and storage identity. Storage paths use IDs and digests, never user-provided filenames.
3. An analysis job runs identification and selected checks. Each external check runs through the execution boundary on a read-only working copy. Its tool name, version, configuration, exit status, runtime, and limitations become evidence.
4. Unsupported formats and missing tools produce `NOT_RUN` or `NEEDS_REVIEW`, never `PASS`.
5. Originals stay immutable. Mutations, extraction, and fault injection happen only on disposable working copies.

### 5.2 Differential parser comparison

1. Select two or more compatible validators or parsers for a format.
2. Run each through the execution boundary against the same read-only artifact copy.
3. Normalise their observations into comparable result records (for example counts, validity decisions, warnings, failure locations).
4. Record declared tool versions and known shared parser libraries. Only describe a pair as independent after checking shared dependencies.
5. Report agreement, disagreement, warnings, and missing coverage. Disagreement is evidence needing review. It is not automatically a vulnerability, and majority vote does not define truth.

### 5.3 Workflow Assurance import

```mermaid
flowchart LR
  RUN["Completed Nextflow or Snakemake run<br/>reports, logs, config, outputs"] --> PARSE["Read-only import adapter"]
  PARSE --> RED["Secret redaction and<br/>parameter/config fingerprints"]
  RED --> W["WorkflowRun + task/tool/environment records"]
  PARSE --> P["ProvenanceEdges<br/>inputs, workflow, tasks, tools, environments, outputs"]
  W --> E["EvidenceRecords<br/>missing or inferred fields marked"]
  P --> E
```

BioSecLab does not run the workflow. It reads existing outputs and metadata. Missing evidence is recorded as missing or inferred, not filled with assumptions. Imported logs and reports are untrusted text and are parsed defensively. Implemented in `modules/workflow_assurance` with Nextflow/Snakemake adapters, bounded reads, redacted fingerprints, provenance nodes/edges, and `workflow.import` evidence; see [workflow-assurance.md](../workflow-assurance.md).

### 5.4 Pipeline Chaos Lab experiment

1. Select an explicitly allowed synthetic or test target. The default is synthetic mode.
2. Run the known-good baseline in a disposable workspace with declared environment, resource budget, timeout, and network disabled.
3. Create a fresh disposable copy of the target and apply exactly one versioned fault with a deterministic seed.
4. Run the same pipeline with the same declared environment and limits.
5. Compare exit status, logs, output existence, hashes, synthetic scientific summary metrics, resource use, and recovery behaviour.
6. Record seed, scenario version, environment, limits, baseline and faulted evidence, differences, and cleanup outcome.
7. Originals and source repositories are never modified. Cleanup removes disposable workspaces.

Implemented in `modules.chaos_lab` and `modules.labrange` with eight versioned built-in scenario plugins, disposable per-experiment workspaces under `<data_dir>/chaos-workspaces/`, file-backed fail-closed kill switch, process-group cancellation cleanup, persisted `Experiment` and `evidence` records, and deterministic LabRange fixtures (`labrange-synthetic-v1@1.0.0`, seed `20261220`); see [chaos-lab.md](../chaos-lab.md) and [labrange.md](../labrange.md).

### 5.5 Airgap Gate decision, approval, and export

```mermaid
flowchart LR
  Q["Quarantined artifact<br/>+ Sentinel / Workflow evidence"] --> POL["Versioned policy evaluation"]
  POL -->|"PASS, WARNING, REJECT, NEEDS_REVIEW"| DEC["PolicyDecision"]
  DEC --> REV["Operator review"]
  REV -->|"Explicit approval bound to digest,<br/>policy version, evidence versions"| REC["Approval record"]
  REC --> MAN["Manifest + portable evidence bundle"]
  MAN --> SIGN["Sign with local trust material<br/>(established signing tool)"]
  SIGN --> EXP["Export record + bundle"]
  EXP --> VER["Offline verification<br/>by another person"]
```

- Mandatory checks that are missing, errored, or not run cannot satisfy a rule.
- If the artifact bytes or digest change, prior approval is invalid.
- Private keys stay outside the application database and never appear in the UI, logs, or reports.
- A valid signature binds content to a key under a trust model. It does not prove content is safe or scientifically correct.

Implemented in `modules/gate` with migration `0003_gate_tables`, versioned JSON policies, digest/evidence-bound approvals, invalidation checks, six-file export bundles, OpenSSL CMS detached signatures, in-toto Statement v1 claims, and a DB-free offline verifier; see [gate.md](../gate.md).

### 5.6 Integrated API, CLI, and web workbench

- `api/routes/dashboard.py` and `dashboard.py` provide `GET /api/v1/dashboard`: aggregate stored counts plus recent jobs, artifacts, findings, workflow runs, experiments, and pending approvals. Dashboard counts are not a security score.
- List and retrieval routes use bounded `limit`/`offset` pagination for artifacts, analyses, findings, jobs, workflow runs, Chaos experiments, and Gate intakes. `POST /api/v1/jobs/{job_id}/cancel` requests safe cancellation. `GET /api/v1/workflows/compare` compares two stored runs. `GET /api/v1/gate/intakes/{gate_id}/evaluation` reconstructs stored Gate evaluation evidence without rerunning policy or checks.
- The React app (`frontend/src/`) calls only `/api/v1` through `api.ts`. Hash-based navigation maps to Dashboard, Artifacts, Workflows, Chaos Lab, Gate, and Jobs. Job submission uses backend job records and polled progress/cancellation. The frontend performs no validation, workflow, policy, or experiment logic.
- Status presentation uses shared badges with text labels, symbols, colors, borders, and descriptions for `PASS`, `WARNING`, `FAIL`, `ERROR`, `NOT_RUN`, `NEEDS_REVIEW`, and policy `REJECT`. No aggregate pass/secure score exists. Detail views show provenance, evidence references, tool/plugin versions, timestamps, status meanings, and limitations.
- Raw artifact/workflow metadata contexts, import/export contexts, storage keys, host-like paths, and sample-like labels are hidden or redacted in the UI by default. Private keys and secrets are never requested or rendered.
- Theme tokens are CSS custom properties on `:root` and `:root[data-theme="dark"]`; the switcher persists `light`/`dark` in local storage and falls back to the system preference. Layouts use responsive grids and table scroll containers for laptop widths.
- The Typer CLI exposes the same service layer with `artifact ingest/list/show`, `sentinel analyse`, `parser compare`, `workflow import/list/compare`, `gate evaluate/approve/export/verify/list`, `chaos run/list`, and `report export` (stored Sentinel/workflow/Chaos/Gate reports as JSON; Sentinel HTML).
- The web workbench and CLI add no separate business-logic layer. The reporting package adds no database migration.

### 5.7 Unified reporting and evidence export

- `ReportingService` builds a redacted `ReportEnvelope` from stored module evidence for `sentinel`, `parser_comparison`, `workflow`, `chaos`, and `gate`. JSON is the source of truth; HTML is a deterministic rendering of the same envelope.
- Envelope metadata lists artifact digests and named artifact references, tool/plugin versions, configuration/policy versions, stored-evidence timestamps, result state, evidence references, limitations, safety notice, and the redaction policy summary. Payloads are canonicalized and bound by `payload_digest`.
- `GET /api/v1/reports/...` exposes report envelopes, HTML, schemas, bundle export/manifest/verification, and reporting capabilities. CLI commands `report export`, `report bundle`, `report adapt`, `report schemas`, and `report verify-bundle` use the same service layer; `verify-bundle` is DB-free and offline.
- Evidence bundles contain `manifest.json` (written last), report JSON, optional HTML, `evidence/evidence-index.json`, mandatory in-toto attestation, optional scoped standards files (`sbom.cdx.json`, `sbom.spdx.json`, `provenance.ro-crate.json`, `findings.sarif`), optional explicitly selected original artifacts under `artifacts/<sha256>/<name>`, and optional CMS signature files.
- Export stages files in a temporary directory, verifies structure and digests, and publishes atomically. The verifier checks safe paths, symlinks, listed/unlisted files, sizes, digests, report/evidence/standard consistency, and attestation subjects. Signatures use CMS detached PEM verified against local trust roots only; unsigned, valid, invalid, and signed-but-untrusted results are distinct.
- Original artifact bytes are included only on explicit request and are copied unchanged and unredacted; all report, index, manifest, and standard text passes through the configured reporting redactor. Standards are projections with explicit semantics notes and unsupported combinations fail with `STANDARD_UNSUPPORTED`.
- `schemas/v1/` holds committed JSON Schemas generated from the contracts; `examples/reports/` holds synthetic examples and a stdlib-only validator that runs without BioSecLab imports. See [reporting.md](../reporting.md) and [ADR 0010](../adr/0010-reporting-and-evidence-export.md).

## 6. Storage boundaries

Storage is split by purpose. The relational database is the index and source of truth for records. File bytes live in a local content-addressed store. Secrets and private keys live outside both.

| Store | Contents | Rules |
|---|---|---|
| Relational database | Artifact metadata, jobs, analysis runs, findings, evidence records, workflow runs and provenance edges, policy decisions, approvals, experiments, audit events, export records. | SQLAlchemy 2 + Alembic. SQLite in v0.1. PostgreSQL-compatible schema and queries. Foreign keys enabled. No large blobs. No private keys or raw secrets. |
| Local artifact store (CAS) | Immutable content-addressed file bytes. Namespaces: `quarantine`, `working`, `approved`, `exports`. | Paths derived from digests or generated IDs, never user filenames. Originals immutable. Working copies are disposable. Atomic moves within the same filesystem. |
| Disposable workspaces | Temporary copies and tool outputs for one job or experiment. | Created under a job-scoped directory with limits, cleaned on success, failure, timeout, and cancellation. Never inside source data folders. |
| Reports and exports | JSON report envelopes, HTML reports, portable evidence bundles (manifest, evidence index, standards projections, optional selected artifacts, optional signatures), Gate export archives, verification results. | Deterministic report JSON/HTML where possible. Versioned schemas and template. Redacted before writing; explicitly included original artifacts are unredacted and labelled. Export records list exactly what left the controlled environment. |
| Secrets and keys | Signing keys, trust roots, any future credentials. | Outside the database and repository. Referenced by path or environment variable. File permissions restricted by the administrator. Never logged. |

Local data directory layout (artifact store implemented in `modules/sentinel/store.py`; report export writes only to caller/CLI-chosen files, API-created bundles go under `report-bundles/`, Chaos workspaces are removed after each experiment, and the optional kill switch file lives at the data directory root):

```text
$BIOSECLAB_DATA_DIR/
  bioseclab.sqlite3          # database (plus SQLite sidecar files)
  artifact-store/
    quarantine/sha256/<aa>/<digest>  # immutable original bytes
    working/                 # disposable per-analysis copies
    approved/                # approved Gate bytes
    exports/                 # export bundles
  chaos-workspaces/          # root for disposable per-experiment directories (cleaned)
  chaos-kill-switch.json     # optional file-backed kill switch state (fail-closed)
  report-bundles/<bundle_id>/  # bundles created through the API (manifest, report, standards, ...)
  trust/                     # local trust roots for Gate and bundle verification
```

Configuration is non-secret and documented with an example file. Secrets are supplied by environment or administrator-managed files. Backups must include the database and the artifact store together, plus trusted public keys needed for later verification.

## 7. Execution boundaries

Execution boundaries are where BioSecLab hands work to code it does not control. Each boundary must be explicit and narrow.

| Boundary | Who crosses it | Default controls |
|---|---|---|
| API / CLI to backend services | Local operator | Bind API to `127.0.0.1` only. Validate all input at the boundary with Pydantic. No authentication in v0.1 because it is single-user and loopback-only; this is a documented assumption, not a security feature. |
| Backend to external tool processes | Validators, parsers, scanners, signing tools | Explicit executable allow-list. Argument arrays only, never shell string concatenation. Timeout, CPU/memory/PID budgets where available, isolated workspace, read-only input, no network by default, structured capture with redaction, process-group cleanup. |
| Backend to containers | Untrusted or third-party tools and pipeline runs | Rootless Podman preferred. Non-root user inside the container. Read-only mounts where possible. No network by default. CPU, memory, PID, and time limits. Image pinned by digest. Docker-compatible adapter where practical. |
| Backend to plugins | Plugin adapters | Versioned manifest validated strictly. Built-in plugins ship with BioSecLab. Untrusted or third-party plugin code runs out-of-process through the execution boundary, never imported into the backend process. |
| Backend to untrusted content | Imported files, archives, workflow logs and reports | Treated as data only. Bounded reads and archive inspection. No execution. Output rendering escapes untrusted values. |
| Backend to host OS | All of the above | Non-root execution under the operator's account. Rootless containers. Host configuration is never modified. |

**Important limitation:** containers and subprocess isolation are defence layers, not proof of complete isolation. A kernel or runtime vulnerability can break out. Third-party tools can still be malicious or vulnerable. See [docs/security/threat-model.md](../security/threat-model.md).

## 8. Persistence and data compatibility

- SQLAlchemy 2 declarative models and repositories keep module logic away from SQL.
- Alembic owns all schema changes. Tests check that migrations apply from an empty database and that schema metadata matches models.
- SQLite runs with foreign keys enabled and a busy timeout. Write transactions are short. Long-running external work happens in jobs outside database transactions.
- PostgreSQL readiness rules: use portable column types, explicit string IDs or portable UUID handling, UTC timestamps, standard `JSON` columns through SQLAlchemy, and no SQLite-only SQL in repositories. CI should run the same persistence tests against PostgreSQL when available.
- Evidence, API, plugin, and report schemas carry explicit version identifiers. See [ADR 0008](../adr/0008-api-versioning.md).

## 9. Local single-node deployment (target)

```text
One workstation or local server
└── Operator OS account (non-root)
    ├── bioseclab backend process (FastAPI + job manager), bound to 127.0.0.1
    │   ├── serves /api/v1 and the built frontend assets
    │   ├── uses local SQLite database and local CAS directory
    │   └── starts short-lived rootless Podman containers or allow-listed subprocesses
    ├── bioseclab CLI process (Typer) using the same service layer and data directory
    ├── rootless Podman (preferred container runtime, user session)
    └── locally installed validators, parsers, signer/verifier tools
```

- No inbound network exposure by default. No outbound network by default. No telemetry.
- One backend and one CLI writer at a time. A lock or single-writer rule prevents conflicting background job managers.
- Optional Docker compatibility adapter where Docker is installed, with the same controls. Apptainer is a later adapter.
- Offline operation after installation: no runtime dependency on external services.
- Data directories are configurable, documented, and ignored by git.

## 10. Extension points for future work

The architecture leaves these seams without implementing future features now:

- **Workflow adapters:** add CWL, Galaxy, WDL, or runtime wrappers behind the same read-only import contract.
- **Execution adapters:** add Apptainer, Slurm, or remote workers behind the execution boundary. The domain layer does not depend on Podman.
- **Plugin capabilities:** identification, validator, parser, workflow adapter, scanner, fault scenario, exporter, signer. New capabilities add manifests, not new core paths.
- **Policy rules:** versioned rule definitions evaluated over evidence records, with stable outcome semantics.
- **Report exporters:** deterministic HTML and scoped in-toto, CycloneDX, SPDX, RO-Crate, and SARIF projections from internal report envelopes. New exporters should map from versioned envelopes and declare semantic scope.
- **Signer/verifier adapters:** wrap established tools and locally managed trust roots. BioSecLab does not invent a signing format.
- **LabRange fixture manifests:** implemented for Sentinel, Chaos Lab, Gate demos, and integration tests; new fixtures extend the versioned manifest and deterministic generator.

## 11. What this architecture does not provide in v0.1

- No multi-user identity, roles, or permissions.
- No remote workers, distributed queue, or Kubernetes deployment.
- No PostgreSQL as the default deployment, only a tested-compatible persistence path.
- No workflow execution or scheduling.
- No guarantee that a check pass means a file is safe, correct, or compliant.
- No complete isolation against a compromised kernel, container runtime, or host account.
- No full simulated laboratory or broad format coverage.
