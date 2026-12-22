# Known Limitations

- **Date:** 2026-12-22
- **Scope:** BioSecLab v0.1.0rc1

This file records explicit limitations for v0.1.0rc1. Explicit limitations are
part of trustworthy scientific software.

## 1. Capability scope

1. **Local assurance workbench.** BioSecLab includes the backend foundation,
   secure artifact intake and BioFile Sentinel for FASTQ, FASTA, VCF, and BAM,
   read-only Workflow Assurance for Nextflow and Snakemake metadata, Airgap
   Scientific Gate approval/export/signing/offline verification, Pipeline Chaos
   Lab synthetic fault experiments, the LabRange synthetic fixture catalogue,
   an integrated API/CLI/web workbench with dashboard, job progress, safe
   cancellation, and light/dark themes, and a unified reporting layer with
   deterministic JSON/HTML envelopes, versioned schemas, portable evidence
   bundles, an offline verifier, configurable redaction, and scoped standards
   adapters. Workflow execution and scheduling do not exist.
2. **Built-in checks are initial strict checks, not full specification
   conformance.** FASTQ parsing expects strict four-line records and does not
   accept wrapped sequences. FASTA, VCF 4.x, and BAM checks cover common
   structural and semantic rules (headers, required fields, record bounds,
   BGZF CRC/ISIZE/EOF, CIGAR references, basic auxiliary field bounds) but do
   not replace specialized validators or cover every edge case of each
   specification.
3. **Scientific plausibility checks are simple heuristics.** Examples include
   high N fraction, low mean base quality in FASTQ, low-complexity or
   composition warnings, and missing genotype calls in VCF. They can raise
   false warnings on legitimate data and cannot establish biological
   correctness.
4. **External tool integrations are optional and not bundled.** Adapter
   execution, parser agreement/disagreement, invalid output, rejection, and
   timeout behavior are covered by synthetic stubs, and real `seqkit` v2.14.0,
   `bcftools`/`samtools` 1.23.1, `file` 5.48, and `gzip` 1.15 were validated on
   public real datasets (see [real-world-validation.md](real-world-validation.md)).
   Those tools must still be installed and allow-listed by the operator, and
   other versions or unusual outputs may expose new edge cases. When tools are
   missing or not allow-listed, adapters return `NOT_RUN`, `TOOL_NOT_ALLOWED`,
   and partial-coverage warnings instead of passing.
5. **Podman mode does not run Sentinel external adapters.** With execution mode
   `podman`, allow-listed external adapters return `NOT_RUN` because no
   container image mapping is configured. Built-in parsers still run locally on
   a read-only working copy.
6. **Archive inspection is bounded listing and probing only.** Supported
   containers are ZIP, TAR, gzip, bzip2, xz, and nested combinations of those
   types. RAR, 7z, installer formats, and other archive types return
   `ARCHIVE_UNSUPPORTED` / `NEEDS_REVIEW`. There is no general extraction
   feature. Encrypted or unusual headers can hide entries; limits can reject
   legitimate large archives.
7. **Archive and parser findings are not malware detection.** Active-content
   detection uses extension and signature hints and flags files for review
   only. It is not antivirus or a sandbox detonation system. Passing checks do
   not prove a file is safe.
8. **Content-addressed intake deduplicates identical bytes.** Re-ingesting the
   same bytes returns the existing artifact record; a later ingestion under a
   different source label or filename does not create a new metadata record.
   The original display name and context from the first intake are preserved.
9. **Quarantine read-only mode is not tamper evidence.** Quarantine files are
   stored with mode `0400`, but a process running under the same OS account can
   change permissions or replace local files. Database rows and audit events
   are not cryptographically chained.
10. **Reports are deterministic views of stored evidence.** JSON report
    envelopes are the structured source of truth; HTML is a static readable
    rendering with escaping and a strict CSP. Reports are rebuilt from stored
    module records and evidence rather than stored report snapshots. PDF export,
    rich report storage, and free-form report editing are not implemented.
11. **Single-user loopback API without authentication.** Any local process
    under the operator account can use the API when the backend runs. Redaction
    of source/context/tool output is pattern-based and can miss unusual secrets.
12. **Bounded limits are configurable.** Default limits can reject legitimate
    large research files or archives; operators must review and adjust them for
    their environment. For example, the default 128 MiB decompressed scan limit
    stops the 2.06 GB (decompressed) GIAB HG001 benchmark VCF at 251,853 records
    with `FORMAT_SCAN_LIMIT` / `NEEDS_REVIEW`; a full 3,893,341-record scan
    passed after setting `BIOSECLAB_SENTINEL_MAX_DECOMPRESSED_BYTES`,
    `BIOSECLAB_SENTINEL_MAX_RECORDS`, and a higher tool timeout (see
    [real-world-validation.md](real-world-validation.md)).

## 2. Workflow Assurance and Gate

1. **Workflow import is read-only metadata import only.** It can read
   documented Nextflow/Snakemake files and an explicit `run-metadata.json`
   contract. It does not run workflow managers, resolve registries, fetch
   containers, or verify that a declared tool/container was actually used.
   Unusual log/report formats leave fields missing instead of guessing.
2. **Inferred provenance is a guess, not evidence.** Edges derived from
   process/rule names or default environments carry `inferred=true`.
   Fingerprints cover redacted inputs only, so changing a secret value does not
   change the fingerprint. Redaction is pattern-based and can miss unusual
   secrets.
3. **Reproducibility is not assessed.** `reproducibility_status` is always
   `NOT_ASSESSED`; imported fields do not demonstrate reproducibility and no
   controlled re-execution comparison exists.
4. **Policies evaluate stored evidence only.** Custom policies must name check
   names or finding codes produced by installed plugins. Missing/errored
   mandatory conditions cannot satisfy a rule, but a policy author can
   explicitly map them to `WARNING`, which remains approvable as a warning and
   is not a pass.
5. **Evidence binding is digest-based, not a full snapshot.** Approval binds
   evidence records/findings and policy/decision fields via canonical digest.
   It does not protect against a compromised local database or OS account that
   rewrites all records consistently. Single-user loopback mode still has no
   authentication/RBAC.
6. **Signing uses OpenSSL CMS and local trust roots.** Private-key generation,
   storage, backup, rotation, and revocation are administrator duties
   documented in `docs/gate.md`. No PKI, CRL/OCSP, timestamp authority, or
   hardware key integration is built in. Removing trust from local roots is the
   revocation mechanism.
7. **Export bundles are not encrypted.** Payload, manifest, statement,
   certificate, and signatures are readable by anyone with file access to the
   export directory. Protect export media and transport separately.
8. **A valid signature is not a safety claim.** It authenticates a key
   relationship under a local trust model. It does not prove content is benign,
   scientifically valid, or compliant. Export is not approval to execute; there
   is no auto-approval or execution path.

## 3. Pipeline Chaos Lab and LabRange

1. **Chaos Lab is synthetic-only and narrow.** It executes only the trusted
   synthetic Python pipeline against disposable copies of LabRange fixtures. It
   does not run arbitrary scientific pipelines, Nextflow, Snakemake, or real
   datasets, and the eight built-in scenarios are operational/data-integrity
   cases, not exhaustive fault coverage. Results for one scenario do not prove
   production resilience or scientific correctness.
2. **Local Chaos mode has weak isolation.** The default local backend runs the
   trusted Python pipeline under the operator account. Host network access is
   not blocked, and CPU, memory, and PID budgets are declared and checked by the
   synthetic pipeline, not enforced by host cgroups. The local executable is
   restricted to `sys.executable` or the configured trusted Python token; this
   is an allow-list, not a sandbox.
3. **Podman Chaos execution is not integration-tested.** Container mode builds
   on the shared rootless Podman backend with no network, non-root user,
   read-only mounts, limits, and a required image/digest matching
   `BIOSECLAB_EXECUTION_ALLOWED_IMAGES`, but no digest-pinned synthetic pipeline
   image was available during release testing. Real container execution and
   cgroup enforcement remain unverified. Containers are a defence layer, not
   proof of complete isolation.
4. **Deterministic comparison excludes wall-clock durations and IDs.**
   Experiment, job, and evidence IDs and timing fields vary between runs. Fixed
   seeds repeat scenario mutation, outputs, log hashes, metrics, comparison
   fields, and recovery results. Resource usage in the comparison covers
   declared limits, output counts/bytes, timeout/cancellation flags, and
   stdout/stderr sizes; elapsed wall time is recorded but not treated as
   deterministic.
5. **Kill switch is a local operator control.** The file-backed switch under
   `<data_dir>/chaos-kill-switch.json` fails closed on malformed, oversized,
   unreadable, or symlinked state, blocks new work, and cancels active runs on
   periodic checks. It is not authentication against another process running as
   the same OS account, and direct deletion of the state file is equivalent to
   reset.
6. **Cancellation timing is cooperative/process-group based.** The synthetic
   cancellation scenario uses a deterministic 0.15-second timer inside a
   10-second window. External cancellation and kill switch checks are bridged to
   the execution backend's process-group termination; a very short race remains
   possible between final completion and a stop request, which is recorded as
   an interrupted experiment rather than silently ignored.
7. **LabRange is a small synthetic fixture bundle.** It has fake sample IDs
   `SYN-001` to `SYN-006`, tiny sequence-like records, one toy pipeline/aligner,
   and a tiny Nextflow example. It is not a LIMS, wet-lab simulator, sample
   database, or source of biologically meaningful data. The catalogue is fixed
   at 25 fixtures and does not cover production scale or broad formats.
8. **Nextflow example is not executed.** Nextflow is not bundled with
   BioSecLab. `examples/labrange/main.nf` and `workflow/nextflow.config` are
   read-only synthetic examples, and the demo imports the synthetic
   completed-run fixture with Workflow Assurance instead of running Nextflow.
   Workflow reproducibility remains `NOT_ASSESSED`.
9. **Default LabRange path points to repository fixtures.**
   `BIOSECLAB_LABRANGE_FIXTURE_DIR` must be set to a copied/installed catalogue
   directory in packaged deployments. Regenerating fixtures requires the
   canonical `examples/labrange/` sources and should not follow formatters that
   alter generated copies.
10. **LabRange has no dedicated browser view.** It is operated through the
    service layer, API, and CLI (with catalogue counts visible through the
    dashboard), not a LabRange browser. The generated demo report is labelled
    synthetic but is not a safety, compliance, or scientific-validity
    certification.

## 4. Web workbench

1. **No automated browser tests or cross-browser visual review.** Frontend
   checks use Vitest with happy-dom, TypeScript type checking, ESLint,
   formatting, and a production build. During release checks on 2026-12-22 the
   built workbench was smoke-tested in a Chromium browser at a 1440 px
   viewport: all six routes rendered with demo data in dark and light themes,
   the strict CSP produced no console errors, and the saved theme was applied
   from local storage. No browser automation suite, accessibility audit, or
   cross-browser/responsive visual review is included. Laptop layouts use
   responsive CSS grids/table scroll containers and should be spot-checked in
   the target browser.
2. **Client-side list controls over bounded API lists.** Search, filter, and
   pagination in the UI operate on the latest bounded list fetch (up to 200
   records; API limit up to 500). There is no server-side full-text search,
   total-count pagination, or sorting. Larger datasets need API-side list
   contracts.
3. **UI hiding and redaction are presentation controls.** Raw artifact/workflow
   metadata contexts, import/export contexts, storage keys, host-like paths, and
   sample-like labels are hidden or pattern-redacted in displayed text by
   default. This does not remove data from the backend API, database, or audit
   records, and pattern-based redaction can miss unusual identifiers.
   Single-user loopback mode has no authentication or RBAC.
4. **Jobs use polling and cooperative cancellation.** The UI polls job
   endpoints for progress and cancellation; there are no WebSocket/SSE updates.
   Safe cancellation depends on backend job handlers checking cancellation at
   safe points, so a narrow completion race remains.
5. **Theme switcher is browser-local.** Light/dark choice is saved in browser
   local storage (`bioseclab-theme`) with a system-preference fallback; there
   is no per-user account preference or server setting. The initial HTML load
   applies a saved theme through the local `/theme-init.js` file so the served
   workbench can use a strict Content-Security-Policy without inline script
   exceptions.
6. **Gate approval is not authentication.** The web flow records an explicit
   approver name and rationale bound by the backend to the evidence digest. In
   single-user mode another local process can still act as that operator; use
   OS access controls and process isolation.
7. **Swagger UI is disabled.** The FastAPI `/api/docs` page is disabled because
   it loads JavaScript and CSS from a public CDN, which conflicts with the
   offline and strict-CSP position of the workbench. The OpenAPI schema is
   still served at `/api/v1/openapi.json`.

## 5. Reporting and evidence bundles

1. **Reports are rebuilt from stored evidence, not snapshots.** Envelope
   metadata, payloads, HTML, and standards files are generated from the
   database/artifact store at export time. Bundle evidence indexes list
   evidence identifiers, states, and tool identity only; they are not full
   evidence records or database copies. Re-verifying an old bundle does not need
   the database, but re-exporting a report does, and a modified or deleted
   source record changes future exports.
2. **HTML is static and template-bound.** HTML reports use inline CSS, escaped
   values, and a strict CSP meta tag; there is no JavaScript, remote asset, PDF
   rendering, or rich interactive report. Template version `1.0` is recorded in
   metadata. Changing the template requires a new `template_version` to keep
   determinism claims meaningful.
3. **Redaction is best-effort and regexes are unbounded.** Sample IDs, sensitive
   metadata keys, host paths, environment assignments, secrets, and custom
   patterns are detected with key/pattern rules and can miss unusual, encoded,
   or free-text values. Operator-supplied regular expressions run without a
   timeout and can be expensive on large inputs. Original artifact bytes copied
   into a bundle on explicit request are not redacted. Redaction changes the
   payload and therefore `payload_digest`; stored module records are not
   rewritten by report redaction.
4. **Bundles are neither encrypted nor delta-compressed.** Anyone with file
   access can read reports, manifests, selected artifacts, and signatures.
   Artifact bytes are copied once per digest and only when explicitly selected,
   but large artifacts still make large bundles. Protect bundle media and
   transport separately. Bundle creation uses a temporary staging directory on
   the destination filesystem and refuses non-empty output directories.
5. **Signatures are OpenSSL CMS detached PEM with local trust roots only.**
   Supported key algorithms depend on the installed OpenSSL. There is no CRL,
   OCSP, timestamp authority, transparency log, Sigstore, or hardware-key
   integration; revocation means removing a certificate from local trust roots.
   Signing keys must be usable non-interactively by OpenSSL. The included signer
   certificate is not trusted by itself. A signed bundle without supplied trust
   roots reports `UNVERIFIED_NO_TRUST` and is not `valid`.
6. **A valid verification is not a safety or correctness claim.** Integrity
   checks prove file consistency with the manifest at verification time. A
   valid signature authenticates a key relationship under a local trust model.
   Neither proves content is benign, scientifically correct, complete, or
   compliant, nor that included original artifacts are safe.
7. **External standards are partial, lossy projections.** in-toto covers all
   report kinds as a BioSecLab claim. CycloneDX and SPDX cover only imported
   workflow tool/container metadata (not a complete SBOM, licence statement, or
   vulnerability assessment). RO-Crate is a 1.1 subset packaging adapter, not a
   certified Workflow Run RO-Crate profile. SARIF covers Sentinel and Gate
   findings with lossy level mapping and is not a vulnerability assessment.
   Unsupported combinations fail with `STANDARD_UNSUPPORTED`; requested
   standards are never silently omitted.
8. **Determinism excludes operation metadata and signatures.** For the same
   stored evidence and template version, report JSON, HTML, evidence index, and
   standards files are byte-identical. Bundle IDs, `created_at`, output paths,
   and CMS signature bytes differ between exports. Stored evidence timestamps
   are used instead of the wall clock, so imported records with missing
   timestamps can show limited timestamp metadata.
9. **Schema compatibility and example validation are intentionally simple.** v1
   schemas forbid unknown properties and are checked against generated models in
   tests; breaking changes require a new schema version.
   `examples/reports/validate_examples.py` implements a small standard-library
   JSON Schema subset instead of a full external validator, and external
   standard files are checked for core fields rather than validated against
   official external schemas (which are not bundled).
10. **API-created bundle storage has no retention policy.** Bundles exported via
    `POST /api/v1/reports/bundles` are stored under `<data_dir>/report-bundles/`
    (or `BIOSECLAB_REPORT_BUNDLE_DIR`) with generated IDs and no automatic
    cleanup or quota. CLI exports go to the chosen directory.
11. **Gate export archives and unified report bundles are separate formats.**
    Gate's signed six-file export archive is preserved for compatibility;
    unified bundles are a separate reporting-layer format. Both use the same
    OpenSSL CMS signing configuration and local trust roots, but their manifests
    and verifiers are distinct.

## 6. Operations, platforms, and packaging

1. **Real Podman container execution remains unverified.** Hardened argv
   construction and allow-list rejection are tested with a fake Podman
   executable, but no digest-pinned tool image was run during release testing.
   Container isolation is a defence layer, not proof of complete isolation.
2. **Optional external validator binaries were not verified at release time.**
   `seqkit`, `bcftools`, and `samtools` were not available; `file`, `gzip`, and
   `openssl` were present. Adapter behavior is tested with synthetic executable
   stubs on `PATH`; real `seqkit`/`bcftools`/`samtools` output compatibility
   should be confirmed where those tools are installed.
3. **Known-advisory scans are not proof of security.** Dependency audits and
   static analysis were run before release, and their results are recorded in
   the release notes and [SECURITY.md](../SECURITY.md). Semgrep, Trivy,
   container image scanning, dynamic web application scanning, and a
   penetration test were not run. New or unknown vulnerabilities can exist.
   See [threat-model.md](security/threat-model.md).
4. **Automated browser tests and cross-browser visual review are not part of
   the test suite.** Frontend lint, typecheck, formatting, unit tests, and
   production build pass, and the workbench was smoke-tested in a desktop
   window during release checks. Dedicated browser automation, accessibility
   audits, and cross-browser/responsive visual checks were not run.
5. **Backup/restore scope is SQLite plus durable data-directory files.** The
   archive excludes transient workspaces/in-progress files and does not include
   signing keys, private keys, policy directories, plugin manifests, `.env`,
   LabRange fixture directories, or frontend builds outside the data directory.
   Backups and exports are not encrypted. Restore validates structure, paths,
   symlinks, sizes, SHA-256 digests, and SQLite integrity, but a backup taken
   from a compromised host can still contain malicious or modified data that is
   internally consistent.
6. **Upgrade path is forward-only and migration-tested from 0002 to 0003 and
   from an empty database.** Rollback is restore from backup, not a downgrade
   migration. PostgreSQL is not a supported deployment.
7. **Benchmarks are a single-run synthetic baseline on one shared host.** No
   confidence intervals, CPU pinning, warm-up, cache control, or real scientific
   files were used; external validator and archive/workflow/Gate/reporting
   workloads were not benchmarked. The current baseline
   (`docs/benchmarks/baseline-2026-12-22.json`, Windows 11) measures full
   Sentinel analysis with the bytes-based FASTQ parser at about 17-19 MiB/s
   (3.1-3.8 s for the 64 MiB synthetic dataset); the earlier Linux baseline of
   2026-12-21 measured about 3.6 MiB/s before that optimization. No Rust
   component was added in v0.1 because no measured requirement justifies it
   yet. Revisit with profiled data before adding native code.
8. **No authentication, RBAC, or loopback process isolation.** Any local
   process under the operator account can use the loopback API and read the
   data directory. The API request-body limit and job-queue bound reduce
   accidental resource exhaustion, not a hostile local user.
9. **Wheel does not include the web frontend build.** The wheel bundles
   backend code, migrations, and LabRange fixtures; build the frontend from the
   source checkout with Bun or point `BIOSECLAB_FRONTEND_DIST_DIR` at a built
   `dist`. Running the BioSecLab backend inside a container and Docker as an
   execution backend are not supported in v0.1.
10. **`pip`/wheel/sdist builds are not bit-for-bit reproducible across hosts.**
    Lockfiles, pinned tool versions, SBOM, notices, migrations, and schema
    checks are the reproducibility contract; archive metadata and timestamps can
    differ.
11. **Log retention and export cleanup are operator duties.** No application log
    files are written by default; audit events follow database backups; report
    bundles and Gate exports are not automatically deleted. Transient workspace
    remnants after a crash must be removed only with the backend stopped.
12. **Release metadata is generated from lockfiles with a hand-maintained
    licence map for the runtime Python closure.** Adding or upgrading a runtime
    dependency requires updating `scripts/generate_sbom.py`,
    `THIRD_PARTY_NOTICES.md`, and the SBOM together; `--check` fails if they
    drift. Development/test tools and the container base image are outside the
    SBOM scope.
13. **Redaction remains best-effort and new limits can reject legitimate
    inputs.** API request bodies over 16 MiB (default) receive HTTP 413, queued
    jobs beyond 256 (default) receive `JOB_QUEUE_FULL`, and parser/archive
    limits can mark legitimate large data for review. Operators must tune
    limits and protect host logs, backups, and exports.
14. **Windows package is smoke-tested on Windows 11 x64, with remaining gaps.**
    The portable package is rebuilt by `packaging/windows/build-portable.ps1`
    from a `uv`-managed CPython 3.13 runtime, the locked runtime dependencies
    (including `pywebview` for the native window), the freshly built `bioseclab`
    wheel, the built frontend, and the compiled `BioSecLab.exe` launcher.
    `BioSecLab.exe`, `Start-BioSecLab.cmd`, the health endpoint, the workbench
    with security headers, `/api/docs` returning 404, and `bioseclab doctor`
    were checked from the rebuilt package on Windows 11. The Inno Setup script
    was not compiled or run, the per-user installer was not exercised as an
    installed application, and the executables are not code-signed (item 21).
15. **Windows package lacks external tools and OpenSSL.** The bundle includes
    Python and Python dependencies only. Gate signed export needs OpenSSL and
    `BIOSECLAB_GATE_SIGNING_EXECUTABLE`; Sentinel external adapters need
    separately installed allow-listed tools. The Podman backend fails closed on
    Windows because rootless Podman execution is supported on Linux only in
    v0.1.
16. **Linux AppImage was tested via extract-and-run, not a native FUSE mount.**
    The rebuilt AppImage was smoke-tested with `APPIMAGE_EXTRACT_AND_RUN=1` on
    WSL Ubuntu 24.04: health endpoint, workbench HTML, and the picker route's
    cross-origin rejection were checked. KDE Plasma desktop integration (FUSE
    mount, menu entry, icon, desktop-window or default-browser launch) was not
    tested interactively. `APPIMAGE_EXTRACT_AND_RUN=1` avoids FUSE but takes
    longer to start and relies on a writable temporary directory. AppImage
    portability depends on host glibc compatibility.
17. **Client-side validation is a usability layer, not the security boundary.**
    Whitespace, empty seed, and missing-field checks give immediate visible
    feedback, and API validation/HTTP errors return structured JSON that the UI
    displays. Backend validation remains authoritative.
18. **Desktop launcher is loopback single-user and unauthenticated.** It stores
    data in the per-user application data directory and prefers a native window
    (`pywebview` with the Edge WebView2 runtime on Windows, `pywebview`/WebKit
    on macOS, or a standalone Chromium/Edge app window on Linux), with the
    default browser as the final fallback. It does not add authentication,
    encryption at rest, or code signing. Release executables are unsigned and
    may trigger Windows SmartScreen or macOS Gatekeeper warnings (item 21).
19. **No claim of complete isolation, absence of vulnerabilities, or regulatory
    compliance.** Selected checks and valid signatures are limited evidence;
    v0.1 is a release candidate, not a certified product.
20. **macOS package is built by script and CI, but not yet verified on macOS.**
    `packaging/macos/build-app.sh` assembles `BioSecLab.app` from a
    `uv`-managed CPython 3.13 runtime, the `bioseclab` wheel, and the built
    frontend, and produces zip and dmg artifacts. The release host for this
    candidate is Windows, so the script was reviewed and syntax-checked only;
    the macOS build and smoke test run in the GitHub Actions workflows
    (`.github/workflows/ci.yml` and `release.yml`) and have not been executed in
    this environment. The app uses a free ad-hoc signature and is not
    notarized; `MACOS_SIGN_IDENTITY` and `MACOS_NOTARY_PROFILE` enable Developer
    ID signing and notarization when a paid Apple Developer account is
    available.
21. **Release binaries are not code-signed.** Windows code signing (Azure
    Trusted Signing, an OV/EV certificate, or Microsoft Store submission) and
    Apple Developer ID signing and notarization require paid accounts or
    certificates. The release files are therefore unsigned, or ad-hoc signed on
    macOS only. Check SHA-256 checksums before use; Windows SmartScreen and
    macOS Gatekeeper may show warnings.

## 7. Security and assurance limits by design

1. **Containers alone do not guarantee isolation.** Rootless containers are one
   defence layer. Kernel, runtime, and configuration flaws can break
   containment.
2. **A pass is not proof of safety.** Selected checks can miss defects and
   malicious content. "No finding" is not "safe". A valid signature proves
   key-bound authenticity, not correctness or safety.
3. **Parser disagreement is not a vulnerability.** It is evidence that needs
   review. Majority vote does not establish truth.
4. **Single-user mode has no authentication or authorization.** The v0.1 API is
   bound to loopback, but any local process under the operator account can use
   it.
5. **No host hardening, antivirus, or compliance certification.** BioSecLab
   coordinates selected checks and records evidence. It does not certify
   regulatory compliance or replace security products.
6. **No encryption at rest by BioSecLab.** Database and artifact protection rely
   on OS permissions and disk encryption chosen by the administrator.
7. **Redaction is not perfect.** Free-text logs and unexpected formats can
   contain sensitive values that pattern-based redaction misses.
8. **Offline trust-root exchange and private-key management are administrator
   responsibilities.**
9. **Third-party tools may have vulnerabilities.** BioSecLab records versions and
   limits but cannot fix upstream parser or tool defects.

## 8. Scope limits for v0.1

- Supported scientific formats start with FASTQ, FASTA, VCF, and BAM only.
- Workflow evidence import starts with Nextflow and Snakemake only. BioSecLab
  does not run or schedule workflows.
- Chaos Lab runs only on synthetic or test targets and disposable copies.
- LabRange is a small synthetic fixture bundle, not a full simulated laboratory.
- Deferred: multi-user RBAC, remote execution, Kubernetes, federated deployment,
  plugin marketplace, broad format coverage, PostgreSQL as default deployment,
  HPC/Apptainer, AI features, telemetry, and cloud services. See
  [Scope (v0.1)](scope.md).
