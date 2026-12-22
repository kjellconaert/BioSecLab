# Roadmap

This roadmap lists candidate additions after v0.1. It is a direction, not a delivery commitment. Items are added only when a real use case and a stable contract justify them. The v0.1 scope and its non-negotiable constraints are in [docs/scope.md](docs/scope.md).

## Guiding rules

- Keep local-first, offline defaults and synthetic-only test fixtures.
- Keep the v0.1 safety statements intact: a passing check or valid signature is limited evidence, not proof of safety or compliance.
- Add database migrations for schema changes and update the SBOM and notices for dependency changes.
- Add tests for every new trust boundary, parser, or execution backend.

## Near term

- **Linux desktop window:** optional pywebview extra for native WebKit/GTK windows on Linux, in addition to the existing Chromium/Edge app window and browser fallbacks.
- **macOS verification on hardware:** run the new macOS CI job on arm64 and x86_64 runners, verify the WKWebView window, native file picker, Gatekeeper first-launch flow, and publish the first tested macOS artifacts.
- **Signed release artifacts:** optional code-signing hooks for Windows (paid certificate or Azure Trusted Signing required) and notarization for macOS (paid Apple Developer Program); default builds stay unsigned/ad-hoc because signing credentials are not free. Also a documented reproducible build environment for the AppImage.
- **Podman integration job:** a labelled CI job that runs a digest-pinned test image on a Linux runner with rootless Podman.
- **External validator coverage:** verified adapters for real `seqkit`, `bcftools`, `samtools`, and `file` releases, with recorded version compatibility notes.
- **Inno Setup installer:** build and smoke-test the Windows installer on a Windows host.

## Formats and validation

- Additional sequence and variant formats: CRAM, SAM, GFF/GTF, GenBank, mzML, imaging formats, HDF5, and NetCDF.
- Paired-file and dataset-level checks, including read-pair consistency and manifest-level validation.
- Additional workflow ecosystems: Galaxy, CWL, and WDL imports in read-only mode.
- More policy templates and reusable rule packs for common laboratory release checks.

## Platform and operations

- PostgreSQL deployment guide and migration tests beyond SQLite.
- Multi-user accounts, role-based access control, and multi-person approval for shared deployments.
- Hardware-backed signing keys, key rotation, and multi-party trust models.
- Scheduled backup verification and retention helpers.

## Analysis and reporting

- Additional standard projections and verifiers, including VEX and newer in-toto attestation types.
- PDF report rendering while keeping JSON as the source of truth.
- Optional evidence summaries generated only from stored evidence, with clear labelling and no automatic safety claims.

## Out of scope

These items are intentionally not planned for the local single-user workbench:

- Telemetry, cloud sync, remote vulnerability databases, or SaaS operation.
- Remote execution clusters, HPC schedulers, Kubernetes, or microservice deployment.
- Antivirus claims, digital forensics suites, clinical LIMS features, or regulatory certification.
- Replacing workflow managers, pipeline test frameworks, or bioinformatics validators.
