# Changelog

All notable changes to BioSecLab are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/) intent; versions use PEP 440.
Public contract versioning rules are in [docs/versioning.md](docs/versioning.md).

## [0.1.0rc1] - 2026-12-22

First release candidate for local, single-node use. Tests, demos, bundled
examples, and fixtures use synthetic data; optional public real-world datasets
are not bundled and their validation is documented in
[docs/real-world-validation.md](docs/real-world-validation.md). Passing checks
and valid signatures do not prove safety, scientific correctness, or regulatory
compliance.

### Added

- **Foundation:** modular monolith backend (`bioseclab`), FastAPI/Pydantic API
  under `/api/v1`, SQLAlchemy 2 + Alembic migrations, Typer CLI, bounded
  single-process job manager with cancellation and interrupted-job recovery,
  append-only audit records with redaction, strict plugin manifest registry,
  safe local subprocess and rootless Podman execution backends, React +
  TypeScript + Vite web workbench, and lockfiles (`uv.lock`, `frontend/bun.lock`).
- **BioFile Sentinel:** immutable content-addressed artifact intake with
  quarantine/working/approved storage separation, bounded archive inspection
  (ZIP/TAR/gzip/bzip2/xz and nested combinations, no extraction), FASTQ/FASTA/
  VCF/BAM built-in structural checks, optional allow-listed external adapters
  (`file`, `gzip`, `seqkit`, `bcftools`, `samtools`), differential parser
  comparison, and JSON/HTML reports.
- **Workflow Assurance:** read-only Nextflow/Snakemake metadata, configuration,
  and log import; redacted configuration/parameter fingerprints; traversable
  provenance graph; missing/inferred evidence flags; explicit
  `reproducibility_status=NOT_ASSESSED`.
- **Airgap Scientific Gate:** quarantine intake, versioned JSON policies with
  mandatory-check enforcement, human decisions bound to artifact digest and
  evidence, approval invalidation on change, portable manifests, OpenSSL CMS
  signed export bundles, in-toto Statement v1 claims, local trust roots, and
  database-free offline verification.
- **Pipeline Chaos Lab and LabRange:** eight deterministic synthetic fault
  scenarios on disposable synthetic copies with baseline/fault/recovery
  comparison, file-backed fail-closed kill switch, and the fixed LabRange
  synthetic fixture catalogue and examples.
- **Reporting and evidence export:** one report envelope for all five report
  kinds, deterministic canonical JSON and escaped static HTML with strict CSP,
  versioned schemas under `schemas/v1/`, portable evidence bundles with
  manifest-last writing, in-toto claim, optional scoped CycloneDX/SPDX/RO-Crate/
  SARIF projections, optional CMS signatures, offline bundle verification, and
  configurable redaction.
- **One-command offline demo:** `bioseclab demo --output-dir ./data/demo-run`.
- **Operations:** local backup and restore (`bioseclab admin backup`,
  `bioseclab admin restore`) with SQLite online snapshot, SHA-256 manifest,
  strict path/symlink/digest/size validation, staging, atomic publish, and
  non-empty-target refusal. Configurable API request body limit
  (`BIOSECLAB_API_MAX_REQUEST_BYTES`, default 16 MiB, HTTP 413
  `REQUEST_TOO_LARGE`) and bounded job queue (`BIOSECLAB_JOB_MAX_QUEUED`,
  default 256, `JOB_QUEUE_FULL`). The wheel bundles Alembic configuration,
  migrations, and the LabRange fixture catalogue.
- **Desktop launch:** `bioseclab launch [--host HOST] [--port PORT]
  [--browser/--no-browser]` and `python -m bioseclab`, with free-port
  selection, per-user data directory, and a desktop window. Preferred order:
  a native window through `pywebview` (Edge WebView2 on Windows, WebKit on
  macOS), a standalone Chromium/Edge app window with a dedicated profile, then
  the default browser. `--browser` forces the browser and `--no-browser` starts
  the server only.
- **Native path picker:** artifact path, Gate input path, and workflow run
  directory fields in the web workbench have **Choose file…** and
  **Choose folder…** buttons backed by `POST /api/v1/system/select-path`. The
  endpoint opens the operating system dialog on the local machine (Win32
  common dialogs on Windows, `zenity`/`kdialog`/Tk on Linux, `osascript` on
  macOS), accepts only loopback same-origin requests, allows one dialog at a
  time, and returns only the selected path. Manual path entry still works.
- **Packaging:** Windows x64 portable package (launcher, bundled CPython
  runtime with `pywebview`, install scripts, Inno Setup script) and Linux
  x86_64 AppImage, both rebuilt for this release candidate. The Windows
  portable package was smoke-tested on Windows 11 x64 (launcher, local API,
  workbench, desktop window, native file dialog, picker endpoint). The
  AppImage was smoke-tested on WSL Ubuntu 24.04 via
  `APPIMAGE_EXTRACT_AND_RUN=1` (health endpoint, workbench HTML, picker route).
- **macOS app bundle:** `packaging/macos/build-app.sh` builds `BioSecLab.app`
  (bundle id `dev.bioseclab.app`, `Info.plist`, `launcher.sh`,
  `bioseclab.icns`, `uv`-managed CPython 3.13 runtime, wheel, frontend),
  ad-hoc signed by default with optional `MACOS_SIGN_IDENTITY` and
  `MACOS_NOTARY_PROFILE` Developer ID signing and notarization, and writes
  zip/dmg artifacts with checksums. New `packaging/windows/build-portable.ps1`
  rebuilds the Windows package from a `uv`-managed runtime and the freshly
  built wheel, and `packaging/linux/build-appimage.sh` provides an equivalent
  scripted build.
  GitHub Actions workflows `ci.yml` (macOS app smoke job) and `release.yml`
  (tag-triggered multi-platform release with checksums and a source archive)
  automate the builds; they were not executed in the Windows release
  environment.
- **Doctor command:** `bioseclab doctor [--json]` runs read-only preflight
  checks (data directory, database migration head, built frontend, execution
  mode and allow-lists, loopback port, OpenSSL, Gate signing configuration,
  optional external tools).
- **Performance baseline (Windows):** `docs/benchmarks/baseline-2026-12-22.json`
  records the optimized FASTQ parser baseline; `.gitattributes` normalizes
  line endings for scripts and binary assets.
- **Real-world validation:** public research datasets (Zenodo ONT amplicon
  FASTQ, ENA SRR000001 paired 454 reads, NCBI RefSeq phiX174 and SARS-CoV-2
  genomes, NIST GIAB HG001/NA12878 NISTv4.2.1 GRCh38 benchmark VCF, and Broad
  GATK NA12878/HapMap test BAMs) and public workflow repositories
  (nf-core/rnaseq 3.28.0, snakemake-workflows/rna-seq-star-deseq2 v3.1.2) were
  processed with real external tools (seqkit v2.14.0, bcftools/samtools
  1.23.1, file 5.48, gzip 1.15, OpenSSL 3.5.9) through Sentinel, parser
  comparison, Workflow Assurance, Gate approval/signing/offline verification,
  and report export/bundles; the built browser workbench was also validated
  against real data (Dashboard, Artifacts, Workflows, Gate, Chaos Lab, Jobs,
  with no console errors or failed requests in the final pass). Sources,
  citations, SHA-256 hashes, results, and limits are in
  [docs/real-world-validation.md](docs/real-world-validation.md).
- **Release metadata:** benchmark baseline and analysis (`docs/benchmarks.md`),
  SBOM generator `scripts/generate_sbom.py`, CycloneDX 1.5 SBOM
  `release/sbom/bioseclab-0.1.0rc1.cdx.json`, `THIRD_PARTY_NOTICES.md`, sample
  Gate policy `examples/policies/lab-standard-1.0.0.json`, and documentation
  (`docs/packaging.md`, `docs/benchmarks.md`, `docs/versioning.md`,
  `docs/release-checklist.md`, `docs/scope.md`, `ROADMAP.md`, `SECURITY.md`)
  and [docs/security/threat-model.md](docs/security/threat-model.md).

### Security

- The served web workbench sends a strict Content-Security-Policy
  (`default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none';
  frame-ancestors 'none'`); the inline theme bootstrap moved to
  `frontend/public/theme-init.js`. API responses send `Cache-Control: no-store`,
  and every HTTP response sends `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and a restrictive
  `Permissions-Policy`. Report HTML routes keep their own CSP. The FastAPI
  Swagger UI at `/api/docs` is disabled because it loads CDN assets; the
  OpenAPI schema remains at `/api/v1/openapi.json`.
- Regression tests `tests/test_web_hardening.py` and `tests/test_doctor.py`
  cover the security headers, CSP/offline behavior, disabled docs, and the
  doctor preflight.
- Dependency audits at release time: `pip-audit` on the runtime requirement
  set and on the full locked requirement set (including development tools)
  reported no known vulnerabilities; `bun audit` reported no vulnerabilities in
  226 packages. Bandit reported 0 high, 1 medium false positive (`--tmpfs
  /tmp:rw` container option), and 18 low findings (subprocess-use notes,
  non-cryptographic random use for synthetic fixtures, and `PASS` enum
  literals).
- API exception handlers return JSON errors for malformed JSON (400
  `INVALID_JSON`), request validation (422 `REQUEST_VALIDATION_FAILED`, no
  input echo), 404 `NOT_FOUND`, 405 `METHOD_NOT_ALLOWED` with `Allow`, and
  generic 500 `INTERNAL_ERROR`. The frontend API client reports network
  failures and validation details clearly. Forms reject whitespace-only
  paths/IDs, invalid or empty Chaos seeds, empty kill-switch reasons, and
  incomplete Gate export fields with `role="alert"` messages; in-flight actions
  ignore duplicate clicks.
- Non-loopback `bioseclab serve --host` values are rejected through full
  settings validation.
- Cleanup helpers do not follow symlinks when making workspace/store copies
  owner-writable, so a symlinked entry cannot change permissions of a target
  outside its workspace.
- ZIP archive inspection estimates the declared entry count from the
  end-of-central-directory record before listing entries, rejecting
  entry-count abuse early.
- Evidence-bundle and Gate export verifiers enforce size limits on manifest,
  signature, and statement reads, reject recursive JSON, stream large file
  hashing, and require no unlisted, symlink, or traversal files.
- Workflow import path handling rejects NUL, backslashes, absolute paths,
  empty/`..` segments, and symlink components.
- Reporting and Gate manifest reads enforce an 8 MiB limit with safe parse
  errors.
- Windows support for process-tree cleanup, local execution environment,
  executable path validation, SQLite read-only backup snapshots, report
  cleanup, and a fail-closed Podman backend guard.
- The path-picker endpoint rejects non-loopback clients, `Sec-Fetch-Site:
  cross-site`, and cross-origin or mismatched-port `Origin` headers, and
  refuses concurrent dialogs.
- Windows fixes: allow-list and plugin executable validation accepts
  drive-letter paths with spaces while rejecting shell metacharacters, control
  characters, and `..` segments; Gate signing and verification resolve
  `openssl.exe` from standard install locations when it is not on `PATH`;
  synthetic pipeline fixtures are written with LF line endings; benchmark
  memory metrics use Windows APIs; tests that need symbolic links or POSIX
  shell stubs skip with an explicit reason.
- Desktop window uses `pywebview` as a Windows/macOS platform dependency with
  the system WebView2 or WebKit runtime; the SBOM and third-party notices
  include the new locked packages.
- Regression tests cover path traversal, malformed and forged archives,
  decompression and parser scan limits, malicious filenames, command-injection
  arguments, shell executable rejection, invalid plugin manifests and
  permission expansion, queue back-pressure, interrupted jobs, tool timeouts
  and output limits, malformed tool output, missing tools, workflow symlink
  leakage, bundle tampering, Gate export secret redaction, approval
  invalidation after byte changes, API body limits/validation, and settings
  validation.

### Fixed

- Windows artifact intake now opens source files in binary mode (`O_BINARY`),
  preventing silent truncation at Ctrl-Z bytes and CRLF rewriting of compressed
  and binary inputs (found with real `.fastq.gz`, `.vcf.gz`, and BAM files).
- Sentinel adapters now resolve an allow-listed executable by its plain tool
  name (for example `seqkit` or `bcftools`) when it was allow-listed by full
  path, and `bioseclab doctor` reports allow-listed tools by path.
- The bcftools VCF adapter uses `bcftools stats` and parses the record-count
  summary line instead of streaming every record through a bounded output
  capture, fixing `TOOL_OUTPUT_LIMIT` on real whole-genome VCFs.
- Snakemake workflow import reads `config/config.yaml`, `config/config.yml`,
  and `config/config.json` in addition to root and `workflow/` configuration
  paths, capturing configuration fingerprints for the official
  snakemake-workflows layout.
- Nextflow configuration import reads only top-level `manifest { ... }`
  assignments, so nested contributor `name:` entries and triple-quoted
  description text no longer replace the workflow name (nf-core/rnaseq 3.28.0
  now displays as `nf-core/rnaseq`, not `Robert Syme`); regression test
  `test_nextflow_manifest_contributors_do_not_override_workflow_name`.
- The artifact detail Gate intake with "Backend default policy" now sends a
  null policy reference instead of an empty string, so the backend default
  policy can be selected from the artifact page.
- Tool and plugin version labels in Sentinel, Workflow Assurance, and Gate
  views no longer repeat names or `v` prefixes (for example `seqkit v2.14.0`,
  `file-5.48`, `OpenSSL 3.5.9 ...` instead of `seqkit vseqkit v2.14.0`);
  shared helper `formatToolVersion` with frontend unit tests.
- The Gate detail page disables Approve when the policy outcome is `REJECT`
  (for example the GIAB bounded-scan VCF with `lab-standard@1.0.0`) and shows
  an explanation, while Reject stays available.
- The Gate detail page no longer requests a policy evaluation for a freshly
  quarantined gate before an evaluation exists, removing an avoidable 400
  response from the browser console.

### Changed

- README is now a short landing page with linked documentation buttons and a
  start-here list. Installation, CLI/workbench usage, configuration and
  operations, development and project layout, the documentation index, and
  detailed feature/safety lists moved to `docs/installation.md`,
  `docs/usage.md`, `docs/configuration.md`, `docs/development.md`, and
  `docs/README.md`.
- Version `0.1.0rc1` (frontend `0.1.0-rc.1`).
- FASTQ parsing (`parse_fastq`) now uses bounded byte-line reads and bytes
  operations instead of per-character text loops. On the benchmark large
  dataset this is about 3.2-3.4x faster (10.47 s to about 3.1-3.3 s; full
  Sentinel analysis about 17-19 MiB/s) with the same issue codes, issue
  ordering, and metrics. `identify.py` uses `enumerate` for later-line lookup,
  and dead code was removed from the execution process helper.
- CI checks example validation, SBOM and notices freshness, script lint and
  formatting, and wheel/sdist builds in addition to backend and frontend
  checks.

### Known limitations

See [docs/limitations.md](docs/limitations.md). Notable v0.1 limits:
single-user loopback API without authentication; no encryption at rest or in
backups/exports; weak isolation in the local subprocess backend; rootless
Podman execution not integration-tested with a real image; external scientific
validators (`seqkit`, `bcftools`, `samtools`) are optional and not bundled
(real binaries and public real-world datasets were validated on Windows 11 x64
as recorded in [docs/real-world-validation.md](docs/real-world-validation.md),
while synthetic stubs still cover adapter error and timeout paths);
the Windows portable package smoke-tested on Windows 11 x64 but the Inno Setup
installer not built; release binaries not code-signed (Windows and Apple
signing require paid certificates; the macOS app is ad-hoc signed only); the
macOS app bundle built by script and CI but not yet run on macOS hardware; the
Linux AppImage tested via extract-and-run only; workflow execution and
scheduling not implemented.

## Unreleased

- No changes yet. Future releases must not weaken the v0.1 safety statements,
  must add migrations for schema changes, and must update the SBOM and notices.
