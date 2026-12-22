# Release Checklist - v0.1.0rc1

- **Date:** 2026-12-22
- **Version:** `0.1.0rc1` (PEP 440; frontend `0.1.0-rc.1`)
- **Scope:** Verification items for tagging and publishing the first v0.1
  release candidate
- **Checklist owner:** release operator

Tick every item before tagging `v0.1.0rc1`. Known limitations and residual risks
are listed in [limitations.md](limitations.md) and the
[threat model](security/threat-model.md).

## 1. Scope and architecture

- [ ] Implementation reviewed against the [scope](scope.md),
  [architecture overview](architecture/overview.md), ADRs, and
  [threat model](security/threat-model.md).
- [ ] Modular monolith retained; no microservices, Kubernetes, Redis,
  distributed queue, event bus, or mixed-language core.
- [ ] Local/offline defaults and synthetic-only bundled fixtures preserved
  (real-world validation downloads public datasets to temporary directories and
  records sources, hashes, and results in
  [real-world-validation.md](real-world-validation.md)).

## 2. Security review and tests

- [ ] Reviewed intake/archive inspection, plugin manifests, command
  construction, subprocess handling, path handling, container backend,
  resource limits, cancellation/cleanup, API validation, authentication
  assumptions, secret redaction, approval flow, signing/verification,
  reporting, migrations, and dependency supply chain.
- [ ] Synthetic security tests pass (`tests/test_security_hardening.py`), plus
  robustness tests (`tests/test_robustness.py`) and release operations tests
  (`tests/test_release_ops.py`).
- [ ] No unexpected test skips and no failure hidden. Platform-specific tests
  that need symbolic links, POSIX shell tool stubs, or rootless Podman skip with
  an explicit reason on platforms that do not provide them. The Starlette
  `TestClient` deprecation warning is pre-existing and non-failing.
- [ ] No claim of complete isolation, absence of vulnerabilities, or regulatory
  compliance is made.

## 3. Performance baseline

- [x] `docs/benchmarks.md` and `docs/benchmarks/baseline-2026-12-22.json`
  document wall time, peak memory, and hardware/software context for small,
  medium, and large synthetic FASTQ datasets on Windows 11; the earlier Linux
  baseline `baseline-2026-12-21.json` is kept for history.
- [x] Measured bottleneck recorded (built-in FASTQ parser after the bytes-based
  fast path: ~17-19 MiB/s full Sentinel analysis; hashing ~67-237 MiB/s; peak
  memory flat ~80-81 MB). Same-host large parse improved from 10.47 s to about
  3.1-3.3 s.
- [x] No Rust component added in v0.1 based on measurements; revisit criteria
  documented in [ADR 0009](adr/0009-rust-and-distributed-workers.md).
- [ ] Bounded-concurrency and back-pressure tests pass (`JOB_QUEUE_FULL`, HTTP
  413 request size limit, interrupted job recovery).

## 4. Packaging and operations documentation

- [ ] `docs/packaging.md` covers installation options, Podman setup, optional
  Docker compatibility (not a supported backend), data directories,
  backup/restore, upgrades/migrations, offline mode, log retention, plugin
  installation/trust, supported formats/tools, and known limitations.
- [x] Release build scripts committed: Windows
  `packaging/windows/build-portable.ps1` (run end-to-end on Windows 11),
  macOS `packaging/macos/build-app.sh` (syntax-checked only on Windows), Linux
  `packaging/linux/build-appimage.sh` (syntax-checked only on Windows).
- [x] `bioseclab doctor` preflight command implemented and covered by
  `tests/test_doctor.py`.
- [ ] Sample Gate policy committed at
  `examples/policies/lab-standard-1.0.0.json` and tested with
  `PolicyRegistry`.
- [ ] Synthetic demo `bioseclab demo --output-dir ./data/demo-run` runs offline
  and writes `demo_report.json`.
- [ ] Wheel and sdist build with `uv build`; wheel contains bundled migrations
  and LabRange fixtures.
- [ ] Clean installation of the wheel tested in a fresh virtual environment.
- [ ] Upgrade rehearsal tested: schema revision `0002_finding_category` upgraded
  to `0003_gate_tables` with `bioseclab db upgrade`; artifact
  ingestion/listing works; wheel reinstall verified.
- [ ] Backup and restore tested: archive creation, restore into a new
  directory, artifact and Gate record verification, stored digest check;
  tamper/traversal/symlink/non-SQLite/target-not-empty rejection tests pass.

## 5. Release metadata

- [ ] Version set to `0.1.0rc1` (`pyproject.toml`, `bioseclab.__version__`,
  `uv.lock`; frontend `0.1.0-rc.1`).
- [ ] `CHANGELOG.md` contains the feature summary, security fixes, changes, and
  known limitations.
- [ ] `docs/versioning.md` defines PEP 440/semver intent and independently
  versioned contracts (API, DB migrations, report schemas, bundles, policy,
  plugin manifests, backup, standards, scenarios).
- [ ] `THIRD_PARTY_NOTICES.md` and the CycloneDX 1.5 SBOM
  `release/sbom/bioseclab-0.1.0rc1.cdx.json` match the lockfiles;
  `scripts/generate_sbom.py --check` passes.
- [ ] Legal review of `THIRD_PARTY_NOTICES.md` and the SBOM scope for the
  intended distribution channel; confirm the MIT licence and copyright holder.
- [ ] Decide whether to attach `dist/` artifacts to the release and record
  their SHA-256 checksums outside the repository.

## 6. Verification commands (must pass before tagging)

```bash
uv lock --check --offline
uv run ruff format --check backend tests migrations scripts
uv run ruff check backend tests migrations scripts
uv run mypy
uv run pytest
uv run bioseclab doctor
python3 -I examples/reports/validate_examples.py
uv run python scripts/generate_sbom.py --check
uv build
uv run bioseclab report verify-bundle examples/reports/example-bundle
uv run bioseclab demo --output-dir ./data/ci-demo
(cd frontend && bun run lint && bun run typecheck && bun run format:check && bun run test && bun run build)
```

- [ ] Run the full CI workflow on a clean runner
  (`.github/workflows/ci.yml`, including the macOS app smoke job) and record
  the run URL/ID. The workflow files were updated on 2026-12-22 but not yet
  executed on GitHub.
- [x] Dependency vulnerability scanning: `pip-audit` on the runtime and full
  locked requirement sets reported no known vulnerabilities, and `bun audit`
  reported no vulnerabilities in 226 packages (2026-12-22). Container image
  scanning was not performed.
- [ ] Perform a real rootless Podman run with a digest-pinned image in a
  prepared environment and record results.
- [x] Spot-check the web UI in a supported browser: built workbench loaded in
  Chromium at 1440 px with demo data; all six routes rendered in dark and
  light themes, strict CSP headers present, `/api/docs` returned 404, and no
  console errors or failed requests were recorded.
- [ ] Test the macOS app build and smoke test on a macOS 12+ host (arm64 and
  x86_64) and record the results.
- [x] Real external validators and public real-world datasets validated on
  Windows 11 x64 with `seqkit` v2.14.0, `bcftools`/`samtools` 1.23.1, `file`
  5.48, `gzip` 1.15, and OpenSSL 3.5.9; datasets, citations, SHA-256 hashes,
  and results are in [real-world-validation.md](real-world-validation.md)
  (2026-12-22).
- [ ] Test clean install and backup/restore on the target Linux distribution.
- [x] Smoke-test the Windows portable package on a Windows 11 x64 host:
  `BioSecLab.exe` and `Start-BioSecLab.cmd` started, health endpoint, workbench
  HTML with security headers, `/api/docs` 404, and `bioseclab doctor` were
  checked from the rebuilt package (2026-12-22). The desktop window, native
  path picker, and backup/restore were checked in the previous build with the
  same launcher and runtime layout.

## 7. Tagging and publishing

- [ ] Working tree clean; only intended files committed.
- [ ] Tag `v0.1.0rc1` on the reviewed commit. Do not move or re-point a
  published tag; publish a new pre-release or patch version instead.
- [ ] Attach release artifacts: wheel, sdist, SBOM, notices, changelog,
  Windows portable zip, macOS arm64/x86_64 zip and dmg, Linux AppImage, source
  archive, and SHA-256 checksums. `.github/workflows/release.yml` automates
  this on a `v*` tag; it was not executed in the Windows release environment.
- [ ] Record limitations in the release notes: release candidate, single-user
  loopback, no authentication, no encryption at rest, weak local backend
  isolation, container execution unverified, no compliance or safety
  certification.
