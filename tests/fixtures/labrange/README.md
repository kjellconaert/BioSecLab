# LabRange Synthetic Fixtures

**SYNTHETIC DATA ONLY.** These fixtures support BioSecLab tests and demonstrations. They are
not real research data, a real LIMS, or a wet-lab simulator. Fake sample IDs use the `SYN-`
prefix. No file contains real sample metadata or biologically functional harmful material.

All generated files are deterministic, tiny enough for CI, and listed in `manifest.json` with
SHA-256 digest, size, generation method, intended test, expected result, and cleanup policy.

## Regenerate

```bash
uv run python tests/fixtures/labrange/generate_fixtures.py
```

The generator uses fixed seed `20261220`, copies example sources from `examples/labrange/`,
and writes no timestamps. Re-running it produces byte-identical fixture files.

## Layout

- `reads.fastq`, `reference.fasta`, `sample_sheet.csv`, `metadata.json`, `stage1.json`:
  known-good synthetic inputs.
- `pipeline/synthetic_pipeline.py`, `tool/synthetic_aligner.py`: trusted toy example pipeline
  and synthetic dependency.
- `workflow/main.nf`, `workflow/nextflow.config`, `workflow_run/`: tiny Nextflow workflow and
  completed synthetic run evidence for read-only Workflow Assurance import. BioSecLab does
  not execute the Nextflow workflow in tests.
- `expected/`: deterministic expected summary output and metrics.
- `faults/`: labelled fault variants for data-integrity and operational-resilience tests.

## Cleanup Policy

Fixtures are immutable. Copy them into disposable workspaces before applying a fault. Delete
temporary copies and workspaces after each test or experiment.

Verify the catalogue:

```bash
uv run bioseclab labrange verify
```
