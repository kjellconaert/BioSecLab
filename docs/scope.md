# Scope (v0.1)

- **Date:** 2026-12-21
- **Target:** Local-first, single-user, single-node first release
- **Related documents:** [architecture overview](architecture/overview.md), [threat model](security/threat-model.md), [limitations](limitations.md), [ADRs](adr/README.md)

## 1. Product position

BioSecLab is an **independent assurance and testing layer around existing scientific files and workflows**. It coordinates established validators, parsers, scanners, workflow metadata, and signing tools, then records evidence.

BioSecLab is:

- **not** a replacement for Nextflow, Snakemake, Galaxy, WDL/CWL engines, CWL runners, nf-test, PipeVal, GATK, samtools, or container registries;
- **not** a claim of absolute safety, scientific correctness, or regulatory compliance.

The focus is independent assurance and testing of existing scientific files and pipelines, shown through:

1. evidence-backed parser and validator disagreement reports that do not overstate independence;
2. deterministic, bounded fault experiments against disposable copies;
3. portable offline evidence for intake and export approval.

The v0.1 scope keeps this focus narrow and demonstrable.

## 2. Users and operating model

- **Primary user:** one researcher or research IT operator on a single workstation or local server.
- **Deployment:** one backend process and one local CLI on `127.0.0.1`, one local SQLite database, one local content-addressed artifact store, and optional rootless Podman.
- **Network:** offline by default. No telemetry, cloud service, or remote upload.
- **Data:** synthetic fixtures for demos and tests. Users may analyse their own data locally, but the project does not ship or upload research data.
- **Approval model:** one trusted local operator records explicit approval for one exact artifact digest and one policy/evidence version set. There are no user accounts or roles in v0.1.

## 3. End-to-end path for v0.1

The first release succeeds only if this complete path works offline with synthetic LabRange fixtures, through both the CLI and the web UI, with tests.

| Step | Capability | Done when |
|---|---|---|
| 1. File intake | Copy one synthetic file into quarantine; record stable ID, original filename, size, SHA-256, timestamps, source context, and storage identity. Enforce size and name limits. | The original file is unchanged byte-for-byte. Re-ingesting the same bytes resolves to the same digest and does not duplicate storage. No imported file is executed. |
| 2. BioFile Sentinel | Identify FASTQ, FASTA, VCF, and BAM using extension, magic bytes, and content clues; report mismatches. Run documented structural and semantic checks. Use at least one established external validator or parser where available, recording tool name, version, configuration, exit status, runtime, and limits. | Supported formats have documented checks and synthetic fixtures for valid and malformed files. Unsupported formats and missing tools return `NOT_RUN` or `NEEDS_REVIEW`, never `PASS`. JSON result and readable HTML report exist with limitations. |
| 3. Differential parser comparison | Compare at least two compatible parsers or validators for at least one format where practical. Normalise observations; record shared parser dependencies; report agreement, disagreement, warnings, and missing coverage. | A fixture with disagreement produces a review finding, not an automatic vulnerability claim. Shared dependencies are stated. Missing parsers produce `NOT_RUN`. |
| 4. Basic workflow evidence | Import a completed synthetic Nextflow or Snakemake run from available reports, logs, and metadata in read-only mode. Record workflow revision, config/parameter fingerprints with secrets redacted, tool versions, image references/digests where present, input/output hashes where present, and exit status. Build provenance links. | Missing or inferred evidence is marked. Secrets do not appear in stored evidence, logs, or reports. BioSecLab does not execute the workflow. |
| 5. Small safe Chaos Lab experiment | Run one deterministic, bounded experiment on a disposable copy of a synthetic target (for example, a missing declared input or a truncated input copy) against a toy Python pipeline. | A known-good baseline runs first. One fault applies with a fixed seed and scenario version. Comparison covers exit status, logs, output existence, hashes, and cleanup, not only exit code. Original files and source repositories are unchanged. |
| 6. Approval-ready Gate record | Evaluate a versioned sample policy over the Sentinel and workflow evidence. Record the decision (`PASS`, `WARNING`, `REJECT`, or `NEEDS_REVIEW`). Record explicit operator approval bound to the artifact digest and policy/evidence versions. Generate a manifest and portable evidence bundle. Sign and verify offline with an established signing tool and a local test trust root. | Missing, errored, or not-run mandatory checks cannot pass the policy. Changing the artifact after approval invalidates approval. The bundle verifies offline. A valid signature is documented as key-bound authenticity only, not proof of safety. |
| 7. User access | CLI commands and a web UI call the same backend services for the flows above. | Both interfaces run the full synthetic path. The UI shows explicit states, limitations, job progress, and safe cancellation, and never shows a single "secure" score. |

## 4. In scope for v0.1

- Modular monolith backend: Python, FastAPI, Pydantic, SQLAlchemy 2, Alembic, Typer CLI.
- React + TypeScript + Vite frontend with strict TypeScript settings.
- SQLite as the default database, with a tested, PostgreSQL-compatible persistence path (not a PostgreSQL deployment).
- Local content-addressed artifact storage with separate quarantine, working, approved, and export areas.
- Durable single-node job lifecycle with bounded concurrency, progress, safe cancellation, structured errors, and append-only audit events.
- Versioned domain, API (`/api/v1`), database, plugin, and evidence schemas.
- Versioned plugin manifests and registry, with built-in plugins and out-of-process execution for untrusted plugin code.
- Safe execution abstraction: allow-listed executables, argument arrays, timeouts, resource budgets, isolated workspaces, read-only inputs, no network by default, cleanup, redaction, rootless Podman adapter, and a weaker local subprocess backend limited to explicitly trusted development tools.
- BioFile Sentinel for FASTQ, FASTA, VCF, and BAM, with documented checks, synthetic fixtures, structured JSON results, and HTML reports.
- Differential parser comparison for supported formats where at least two compatible tools are installed.
- Read-only Nextflow and Snakemake evidence import with provenance links and visible gaps.
- Deterministic Chaos Lab with a small safe scenario set on synthetic/test targets, including baseline comparison beyond exit status and proven cleanup.
- Minimal LabRange fixture bundle: sample sheet, fake sample IDs, tiny synthetic sequence-like files, known-good and faulty variants, example toy Python pipeline, and a tiny synthetic Nextflow workflow.
- Airgap Gate: quarantine lifecycle, versioned policy rules, explicit approval, manifest, export record, and offline sign/verify through established tooling.
- Deterministic JSON reports as source of truth; readable HTML reports; portable evidence export bundles with digest verification and redaction; scoped standards projections (in-toto, CycloneDX, SPDX, RO-Crate, SARIF) and an offline verifier.
- Local single-user packaging, setup docs, backup/restore and migration docs, sample configuration, CI, and tests.

## 5. Explicitly deferred (out of scope for v0.1)

Candidate follow-up work is listed in [ROADMAP.md](../ROADMAP.md). Items below
stay out of scope for v0.1.

| Deferred item | Reason and later trigger |
|---|---|
| Multi-user accounts, RBAC, per-user permissions, multi-person approval | v0.1 is single trusted local operator. Add only with a real shared deployment need (post-v0.1). |
| Remote execution, remote workers, worker agents, Slurm, HPC scheduling, Apptainer | v0.1 runs locally. Add an execution adapter when a real site needs it. |
| Kubernetes, Redis, message bus, distributed queues, microservices | No measured requirement. Modular monolith is enough. Add only with a measured scaling or durability requirement. |
| Federated deployment, organisation-wide policy servers, multi-org data sharing | Out of scope. Needs identity and governance design first. |
| Plugin marketplace, plugin registry, third-party plugin distribution, plugin signing | v0.1 uses built-in plugins and, if needed, explicitly installed local manifests. A marketplace needs a trust and review model first. |
| Broad format coverage (CRAM, SAM, GFF/GTF, GenBank, mzML, imaging, DICOM, HDF5, NetCDF, paired-file and dataset-level checks) | v0.1 covers FASTQ, FASTA, VCF, and BAM with documented checks. Add formats only after the plugin and validator contract is stable. |
| Full simulated laboratory (LabRange as a full synthetic research-lab environment or LIMS-like simulator) | v0.1 ships only a small deterministic fixture bundle with a sample sheet and toy workflow. Expand only if integration tests need it. |
| PostgreSQL as the default shared database | Keep a tested compatible persistence path; default stays SQLite. |
| Other workflow ecosystems (Galaxy, CWL, Cromwell/WDL, runtime wrappers/hooks) | Nextflow and Snakemake read-only import only. |
| Full SBOM/signing platform, hardware-backed keys, key rotation workflows, multi-party trust | v0.1 uses external signing tools and local trust roots managed by the administrator. |
| AI/LLM summary or recommendation features | Not needed for v0.1 and adds privacy and trust risk. Any later AI feature may only summarise stored evidence. |
| Telemetry, cloud sync, remote vulnerability databases, SaaS operation | Conflicts with local-first and offline default. |
| nf-test replacement, full workflow test framework, workflow scheduling, or workflow execution | BioSecLab complements and reads existing tools; it does not replace them. |
| Antivirus claims, digital forensics suite, clinical LIMS, compliance certification | Outside the product definition. |

## 6. Non-negotiable constraints

If scope must be reduced, do not remove these:

1. Shared domain contracts and version identifiers.
2. Safe execution boundary and artifact immutability.
3. Explicit result states (`PASS`, `WARNING`, `FAIL`, `ERROR`, `NOT_RUN`, `NEEDS_REVIEW`).
4. No execution of imported content during intake.
5. Human approval bound to immutable digest and policy version.
6. Honest reporting of missing checks, limitations, and test failures.
7. Local/offline operation and synthetic-only fixtures in tests and demos.

## 7. Definition of done for v0.1

- Full synthetic path in Section 3 works offline through CLI and web UI.
- Automated backend, frontend, and end-to-end tests pass in CI without privileged containers or real research data.
- Container-backed integration tests run where rootless Podman is available; when unavailable, the limitation is visible and not silently skipped.
- Security tests cover the trust boundaries and failure modes in the [threat model](security/threat-model.md).
- Clean install, upgrade, backup, and restore are documented and tested.
- Documentation includes supported formats and tools, known limitations, sample policy, threat model, and honest warnings that passing checks do not prove safety.
- No claim of complete isolation, absence of vulnerabilities, or regulatory compliance.

## 8. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| External parser tools are absent or hard to package | Differential comparison becomes empty or fake | When absent, return `NOT_RUN` and show missing coverage. Use a fixture-driven parser adapter with recorded versions. Never fake independence. |
| Rootless Podman is unavailable in CI | Container isolation path is untested | Keep unit tests independent of Podman. Add a labeled container integration job where Podman exists. Document local smoke tests. Do not hide skipped container tests. |
| False sense of safety in UI or reports | Users over-trust results | Always show explicit states, limitations, missing coverage, and "not proof of safety" wording. Test that missing checks cannot render as pass. |
| Single-user loopback API has no authentication | Any local process can approve or export | Bind to `127.0.0.1` by default. Document the assumption. Keep approval paths auditable and digest-bound. Add authentication only with multi-user scope. |
| Archive and parser attack surface | Host compromise or denial of service | Bounded inspection, no extraction by default, disposable read-only copies, timeouts, limits, no network, synthetic adversarial tests. |
| Provenance import leaks secrets from logs/config | Sensitive values stored in evidence | Redact before storage. Prefer fingerprints. Test with synthetic fake secrets across logs, JSON, HTML, manifests, and audit events. |
| SQLite write contention with background jobs | Lock errors or corrupted workflows | Short write transactions, one backend writer, bounded job concurrency, busy timeout, clean cancellation. |
| Schema churn across releases | Evidence becomes incompatible | Versioned contracts, migrations, and schema compatibility tests. |
| Scope creep beyond the narrow path | Release slips or becomes a shallow validator suite | Freeze the deferred list in Section 5. Reject new formats, workflow engines, and UI dashboards unless the v0.1 path needs them. |
| Signing and key handling complexity | Weak or invented crypto, key leakage | Wrap established offline-capable tools only. Keep keys outside the database. Test with throwaway keys. State clearly what a signature proves and does not prove. |
| Chaos Lab damages originals or host | Data loss or unexpected side effects | Synthetic-only default, disposable copies, isolated workspaces, no-network containers, limits, kill switch, tests proving originals unchanged and cleanup complete. |
| CI and install reproducibility across environments | "Works on my machine" release | Lockfiles, pinned images by digest, clean install/upgrade/backup/restore tests. |
