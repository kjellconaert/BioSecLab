# <img src="packaging/assets/bioseclab.png" width="48" alt="BioSecLab logo" /> BioSecLab

[![Documentation](https://img.shields.io/badge/Documentation-docs-0f766e?style=for-the-badge)](docs/README.md)
[![Install](https://img.shields.io/badge/Install-guide-0f766e?style=for-the-badge)](docs/installation.md)
[![Usage](https://img.shields.io/badge/Usage-CLI%20and%20GUI-0f766e?style=for-the-badge)](docs/usage.md)
[![Reports](https://img.shields.io/badge/Reports-evidence-0f766e?style=for-the-badge)](docs/reporting.md)
[![Validation](https://img.shields.io/badge/Validation-real--world-0f766e?style=for-the-badge)](docs/real-world-validation.md)
[![Security](https://img.shields.io/badge/Security-policy-0f766e?style=for-the-badge)](SECURITY.md)

BioSecLab is a local-first workbench for scientific pipeline assurance and testing. It adds an assurance layer around the scientific tools and workflow managers you already use. It does not replace them. It runs on a single machine, keeps data local, and sends nothing to external services.

## What it does

- **BioFile Sentinel**: content-addressed artifact intake, quarantine separation, FASTQ/FASTA/VCF/BAM checks, safe archive inspection, optional external validators, and parser comparison.
- **Workflow Assurance**: read-only Nextflow and Snakemake import, provenance graphs, and run comparison. It never executes workflows.
- **Airgap Scientific Gate**: versioned policies, human approval bound to exact artifact digests, signed export bundles, and offline verification.
- **Reports and evidence**: one report format for all modules, JSON/HTML output, portable evidence bundles, standard projections (CycloneDX, SPDX, RO-Crate, SARIF), and offline verification.
- **Pipeline Chaos Lab and LabRange**: deterministic fault scenarios on disposable synthetic copies, a fail-closed kill switch, and a synthetic fixture catalogue.
- **Workbench, CLI, and API**: a React/TypeScript workbench with light and dark themes and a native file picker, a Typer CLI, and a versioned FastAPI API.

## Start here

- [Install BioSecLab](docs/installation.md): release packages for Windows, macOS, and Linux, or build from source.
- [Use BioSecLab](docs/usage.md): offline demo, CLI examples, workbench flows, and the file picker.
- [Reports and evidence](docs/reporting.md): report exports, evidence bundles, and verification.
- [Configuration and operations](docs/configuration.md): environment variables, database migrations, backup, and restore.
- [Development guide](docs/development.md): tests, checks, frontend dev server, and project layout.
- [Real-world validation](docs/real-world-validation.md): public datasets, workflow repositories, results, citations, and limits.
- [All documentation](docs/README.md): documentation index, module guides, architecture, ADRs, and limitations.

## Safety and limits

- Version 0.1 is single-user and binds to loopback only. It has no login or role-based access control.
- Passing checks, policy outcomes, and valid signatures are limited evidence. They do not prove that a file is safe, scientifically correct, or compliant.
- Imported files are not executed during intake. Archives are inspected in memory without extraction.
- The local subprocess backend has weak isolation. Use the optional rootless Podman backend on Linux for stronger isolation.
- Chaos Lab runs only on disposable synthetic copies and never modifies originals or host settings.
- Release binaries are not code-signed. Verify the SHA-256 checksums before use.

Read [Limitations](docs/limitations.md), the [Threat model](docs/security/threat-model.md), and the [Security policy](SECURITY.md) for details.

## License

BioSecLab is licensed under the MIT License. See [LICENSE](LICENSE) for the full text.

Copyright (c) 2026 Kjell Conaert
