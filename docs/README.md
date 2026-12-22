# BioSecLab Documentation

BioSecLab is a local-first workbench for scientific pipeline assurance and testing. It runs on one machine, keeps data local, and sends nothing to external services.

[![Install](https://img.shields.io/badge/Install-guide-0f766e?style=flat-square)](installation.md)
[![Usage](https://img.shields.io/badge/Usage-CLI%20and%20GUI-0f766e?style=flat-square)](usage.md)
[![Configuration](https://img.shields.io/badge/Configuration-operations-0f766e?style=flat-square)](configuration.md)
[![Development](https://img.shields.io/badge/Development-guide-0f766e?style=flat-square)](development.md)
[![Validation](https://img.shields.io/badge/Validation-real--world-0f766e?style=flat-square)](real-world-validation.md)
[![Back to README](https://img.shields.io/badge/README-project%20home-0f766e?style=flat-square)](../README.md)

## Start here

| Guide | What it covers |
|---|---|
| [Installation](installation.md) | Prerequisites, Windows/macOS/Linux release packages, source setup, first launch, and health check. |
| [Usage](usage.md) | Offline demo, preflight doctor, CLI examples for every module, workbench flows, reports, and the native file picker. |
| [Configuration and operations](configuration.md) | `BIOSECLAB_*` environment variables, database migrations, backup, and restore. |
| [Development](development.md) | Backend and frontend checks, Vite dev server, tests, and project layout. |
| [Real-world validation](real-world-validation.md) | Public datasets and workflows tested, citations, results, defects fixed, and limits. |

## What BioSecLab does

- **BioFile Sentinel**: secure, content-addressed artifact intake with quarantine separation. It checks FASTQ, FASTA, VCF, and BAM files, inspects archives without extracting them, runs optional external validators, and compares parser results.
- **Workflow Assurance**: read-only import of Nextflow and Snakemake metadata, reports, and logs. It builds a provenance graph and compares runs. It never executes workflows.
- **Airgap Scientific Gate**: a quarantine and approval workflow with versioned policies, human sign-off bound to exact artifact digests, and signed export bundles.
- **Pipeline Chaos Lab**: eight controlled fault scenarios that run on disposable synthetic copies. Each run compares a baseline, a faulted copy, and a recovery retry. It includes a fail-closed kill switch.
- **LabRange**: a deterministic synthetic fixture catalogue for reproducible testing.
- **Reporting and evidence export**: one report format for every module, with JSON and HTML output, portable evidence bundles, standard formats (CycloneDX, SPDX, RO-Crate, SARIF), and offline verification.
- **Web workbench**: a React and TypeScript interface for all modules, with light and dark themes. Path fields include **Choose file…** and **Choose folder…** buttons that open the native file dialog; manual path entry also works.
- **Desktop window**: `bioseclab launch` and the release launchers open the workbench in a native desktop window when the runtime is available, with a browser app window and the default browser as fallbacks.
- **CLI, API, and preflight doctor**: a Typer CLI, a versioned FastAPI API, and `bioseclab doctor` for read-only local preflight checks.

## Modules

- [BioFile Sentinel](sentinel.md)
- [Workflow Assurance](workflow-assurance.md)
- [Airgap Scientific Gate](gate.md)
- [Reporting and evidence export](reporting.md)
- [Pipeline Chaos Lab](chaos-lab.md)
- [LabRange](labrange.md)

## Architecture and design

BioSecLab has a Python backend built with FastAPI, Pydantic, SQLAlchemy 2, Alembic, and Typer. The web workbench uses React, TypeScript, and Vite. Data is stored in local SQLite.

Execution has two backends: a **local subprocess** backend with weak isolation for allow-listed development tools, and a **rootless Podman** backend with no network by default, read-only mounts, resource limits, and digest-pinned images. The desktop window uses pywebview on Windows and macOS, and a standalone Chromium or Edge app window on Linux when one is installed.

- [Architecture overview](architecture/overview.md)
- [Scope (v0.1)](scope.md)
- [Architecture decision records](adr/README.md)
- [Plugin manifest contract](plugins/README.md)
- [Versioning policy](versioning.md)
- [Benchmarks and performance baseline](benchmarks.md)

## Validation, security, and limits

- [Real-world validation](real-world-validation.md)
- [Known limitations](limitations.md)
- [Security threat model](security/threat-model.md)
- [Security policy](../SECURITY.md)
- [Release checklist](release-checklist.md)

Safety rules for all versions:

- Imported files are never executed during intake or analysis. Archives are inspected in memory without extraction.
- Passing checks do not prove a file is safe, scientifically correct, or compliant. Missing tools, unsupported formats, and incomplete coverage are reported as `NOT_RUN`, `ERROR`, `NEEDS_REVIEW`, or `WARNING`, never as `PASS`.
- The backend binds to loopback only in v0.1 and has no user authentication. It is single-user.
- The local subprocess backend provides weak isolation. Use the rootless Podman backend for stronger isolation.
- Private signing keys stay outside the database and repository.
- A valid signature proves key-bound authenticity under a local trust model. It does not prove content is safe or scientifically correct.
- The served workbench uses a strict Content-Security-Policy with no inline scripts and no remote assets. API responses use `Cache-Control: no-store`, and responses send standard security headers. The Swagger UI at `/api/docs` is disabled; the OpenAPI schema is at `/api/v1/openapi.json`.
- Release binaries are not code-signed; check SHA-256 checksums before running them.
- Chaos Lab runs only on synthetic or declared test targets in disposable copies and never modifies originals or host settings.

## Packaging and project files

- [Packaging and local operations](packaging.md)
- [Changelog](../CHANGELOG.md)
- [Roadmap](../ROADMAP.md)
- [Third-party notices](../THIRD_PARTY_NOTICES.md)
- [Report examples](../examples/reports/README.md)
- [License](../LICENSE)
