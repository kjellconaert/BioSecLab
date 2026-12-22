# Usage

This guide shows the main CLI and web workbench flows. Module details, API endpoints, and limits are in each module guide: [BioFile Sentinel](sentinel.md), [Workflow Assurance](workflow-assurance.md), [Airgap Scientific Gate](gate.md), [Pipeline Chaos Lab](chaos-lab.md), [LabRange](labrange.md), and [Reporting](reporting.md). Installation steps are in [Installation](installation.md).

## Offline demo

Run the full synthetic demonstration:

```bash
uv run bioseclab demo --output-dir ./data/demo-run
```

This verifies the LabRange catalogue, runs Sentinel intake and analysis, imports a read-only workflow run, runs a Chaos Lab experiment, evaluates a Gate policy, and writes `demo_report.json`. All generated files are labelled as synthetic.

## Real-world validation

BioSecLab was tested on public research datasets and workflow repositories from Zenodo, ENA, NCBI RefSeq, NIST GIAB, the Broad Institute GATK test resources, nf-core, and snakemake-workflows. Sources, citations, exact file hashes, tool versions, results, and limitations are in [Real-world validation](real-world-validation.md). Those datasets are downloaded from their public sources and are not bundled with BioSecLab.

## Local preflight check

```bash
uv run bioseclab doctor
uv run bioseclab doctor --json
```

The doctor is read-only and reports OK, WARNING, or ERROR for the data directory, database schema revision, built frontend, execution mode, loopback port availability, OpenSSL, Gate signing configuration, and optional external tools.

## BioFile Sentinel

```bash
uv run bioseclab artifact ingest tests/fixtures/sentinel/valid.fastq --source local-test
uv run bioseclab artifact list
uv run bioseclab sentinel analyse <artifact-id>
uv run bioseclab parser compare <artifact-id> --report-json parser-comparison.json
```

See [BioFile Sentinel](sentinel.md) for checks, archive inspection, external validators, and limits.

## Workflow Assurance

```bash
uv run bioseclab workflow import tests/fixtures/workflow/nextflow_complete
uv run bioseclab workflow list
uv run bioseclab workflow compare <left-run-id> <right-run-id>
uv run bioseclab workflow provenance <workflow-run-id>
```

See [Workflow Assurance](workflow-assurance.md) for supported metadata, fingerprints, and missing-evidence rules.

## Airgap Scientific Gate

```bash
export BIOSECLAB_GATE_SIGNING_CERTIFICATE_PATH=/path/to/signer-cert.pem
export BIOSECLAB_GATE_SIGNING_PRIVATE_KEY_PATH=/path/to/signer-key.pem

uv run bioseclab gate intake tests/fixtures/sentinel/valid.fastq
uv run bioseclab gate evaluate <gate-id>
uv run bioseclab gate approve <gate-id> --approver "Local Reviewer" --rationale "Reviewed synthetic fixture"
uv run bioseclab gate export <gate-id> --destination "Offline recipient" --purpose "Demo" --exported-by "local-operator"
uv run bioseclab gate verify <bundle-directory> --trust /path/to/signer-cert.pem
```

On Windows, OpenSSL is located automatically from the standard install locations. You can also set `BIOSECLAB_GATE_SIGNING_EXECUTABLE` to the full path of `openssl.exe`. Spaces in the path are allowed. See [Airgap Scientific Gate](gate.md) for policies, trust roots, and export details.

## Pipeline Chaos Lab

```bash
uv run bioseclab labrange verify
uv run bioseclab chaos scenarios
uv run bioseclab chaos run truncated-input-copy --seed 20261220 --report-json chaos-report.json
uv run bioseclab chaos kill-switch --reason "Operator stop"
uv run bioseclab chaos kill-switch-reset
```

Chaos Lab runs only on disposable copies of synthetic targets. See [Pipeline Chaos Lab](chaos-lab.md) and [LabRange](labrange.md).

## Reports and evidence bundles

```bash
uv run bioseclab report export --kind workflow --id <workflow-run-id> --format html --output workflow-report.html
uv run bioseclab report bundle --kind workflow --id <workflow-run-id> --output ./evidence-bundle
uv run bioseclab report verify-bundle ./evidence-bundle
```

See [Reporting and evidence export](reporting.md) for schemas, standards projections, redaction, and verification.

## Web workbench

The workbench has separate flows for artifacts, workflows, Chaos Lab, Gate, jobs, and a dashboard. Start the backend and open the workbench with:

```bash
uv run bioseclab launch
```

For frontend development, run the Vite server in a second terminal:

```bash
cd frontend
bun run dev
# http://127.0.0.1:5173
```

The Vite dev server proxies `/api` to `http://127.0.0.1:8000`.

### File and folder picker

The artifact path, Gate input path, and workflow run directory fields each have a button that opens the native file or folder dialog on the machine that runs the backend:

- **Windows:** Win32 common file dialog and folder browser.
- **Linux:** `zenity`, `kdialog`, or a Tk dialog when a graphical session is available.
- **macOS:** the system file dialog through `osascript`.

The picker is available only to local loopback clients of the workbench and accepts same-origin requests only. It returns the chosen path and never lists files or directories. If no dialog is available, the workbench shows a message and manual path entry keeps working.

## Using your own tools and data

External scientific validators (`seqkit`, `bcftools`, `samtools`, `file`, `gzip`) and OpenSSL are optional and not bundled with the release packages. Configure allow-listed tool paths and other settings with environment variables in [Configuration and operations](configuration.md). Imported files are never executed during intake or analysis.
