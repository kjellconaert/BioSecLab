# LabRange

- **Date:** 2026-12-20
- **Status:** Implemented as a deterministic synthetic fixture catalogue

LabRange is a small synthetic research-laboratory fixture bundle for demonstrations and
integration tests. It is not a real LIMS, a wet-lab simulator, a sample-management system, or a
source of real or biologically functional data. Every sample ID is fake (`SYN-001` through
`SYN-006`), every record is synthetic, and every manifest entry is labelled synthetic.

## Catalogue

- **Catalogue ID:** `labrange-synthetic-v1`
- **Version:** `1.0.0`
- **Fixed seed:** `20261220`
- **Generator:** `labrange-generator/1.0.0`
- **Checked-in root:** `tests/fixtures/labrange/`
- **Canonical examples:** `examples/labrange/`
- **Size:** 25 manifest-listed fixtures, kept small for CI.

The checked-in catalogue contains:

- `sample_sheet.csv` with fake sample IDs `SYN-001` to `SYN-006` and synthetic assay/panel labels.
- `reads.fastq` with tiny deterministic synthetic sequence-like records named `@SYN-001.R1` etc.
- `reference.fasta` with a tiny synthetic reference labelled `SYN-REF-001`.
- `metadata.json` with non-sensitive synthetic assay, panel, and reference labels.
- `stage1.json`, a deterministic synthetic intermediate computed from the synthetic reads,
  reference, and sample sheet with fixed rounding and SHA-256 digests.
- `pipeline/synthetic_pipeline.py`, copied verbatim from `examples/labrange/synthetic_pipeline.py`.
- `tool/synthetic_aligner.py`, a toy stdlib-only synthetic aligner.
- `workflow/main.nf` and `workflow/nextflow.config` as a tiny Nextflow fixture.
- `expected/summary.json` and `expected/metrics.tsv`, deterministic known-good pipeline outputs.
- `faults/` labelled fault variants: truncated reads, altered non-sensitive metadata, corrupted
  stage-1 intermediate, alternate sample-sheet metadata, and missing/unavailable markers for
  input, reference, and tool.
- `workflow_run/` a synthetic completed run directory for read-only Workflow Assurance import,
  with metadata, logs/config, inputs, reference, pipeline info, and outputs. Its input digest
  matches the synthetic `reads.fastq` fixture.

## Manifest

`tests/fixtures/labrange/manifest.json` lists every fixture. Each entry records:

- `path` (relative POSIX path), `synthetic: true`, `classification` (`known_good` or
  `labelled_fault`), and `fixture_kind`;
- `sha256` and `size_bytes` for digest and size verification;
- `generation_method` (fixed seed, copied example, computed expected output, or labelled fault
  derivation);
- `intended_test` and `expected_result`;
- `cleanup_policy` requiring immutable fixtures, disposable copies only, and deletion of
  temporary copies/workspaces after each test or experiment.

Verification checks manifest validity, duplicate paths, path containment, symlink components,
regular non-symlink files, sizes, SHA-256 digests, and unlisted files. The expected output
fixtures contain no timestamps so regeneration is byte-repeatable.

## Regeneration and verification

```bash
# Regenerate the checked-in catalogue with the fixed seed
uv run bioseclab labrange generate

# Verify digests, sizes, safety, and manifest coverage
uv run bioseclab labrange verify

# Print the catalogue as JSON
uv run bioseclab labrange catalogue

# Regenerate into another directory
uv run bioseclab labrange generate --output /tmp/labrange-copy
```

The generator reads the canonical examples under `examples/labrange/` and writes deterministic
fixtures, directly executed expected outputs, and `manifest.json` through
`tests/fixtures/labrange/generate_fixtures.py` or the module API
`generate_labrange_fixtures(path, seed=20261220)`. Do not run formatters on the generated
fixture copy; the catalogue digest is verified against the generator output.

Configuration: `BIOSECLAB_LABRANGE_FIXTURE_DIR` overrides the default repository fixture path.
In a packaged installation, set this variable to a writable/copied catalogue directory.

## Python and Nextflow examples

- `examples/labrange/synthetic_pipeline.py`: stdlib-only trusted synthetic pipeline. It accepts
  `--input-dir`, `--work-dir`, `--memory-mb`, `--cpu-count`, and `--cancel-window-ms`; validates
  synthetic FASTQ/FASTA/metadata/intermediate/tool inputs; checks the declared CPU/memory budget;
  writes deterministic `summary.json` and `metrics.tsv`; emits `METRICS_JSON` on stdout and
  stable error codes on stderr.
- `examples/labrange/synthetic_aligner.py`: toy aligner used by the synthetic pipeline.
- `examples/labrange/main.nf` and `examples/labrange/nextflow.config`: tiny Nextflow workflow
  using only synthetic data, labelled clearly as synthetic and example-only.
- `examples/labrange/sample_sheet.csv`: synthetic sample sheet template.

Nextflow is not bundled with BioSecLab, so the Nextflow example is a
read-only example/fixture and is not executed by the demo or Chaos Lab. The synthetic completed
run under `tests/fixtures/labrange/workflow_run/` is imported read-only by Workflow Assurance.

## API

- `GET /api/v1/labrange/catalogue` — return the verified-shape catalogue.
- `GET /api/v1/labrange/verify` — verify files and return errors/digests.

## Tests

`tests/test_labrange.py` checks catalogue completeness and synthetic labels, manifest fields and
digests, fixed-seed byte-repeatable regeneration, original fixture preservation, tamper/missing/
unlisted file detection, and CLI catalogue/verify/generate behavior. `tests/test_chaos_lab.py`
and `tests/test_demo.py` verify that experiments and the demo keep fixture digests unchanged.

## Limitations

- LabRange is a minimal deterministic fixture bundle, not a full simulated laboratory or LIMS.
- Records are synthetic sequence-like text designed for structural and pipeline testing; they
  have no biological meaning.
- The catalogue is small and fixed; it does not cover production-scale data, real sample
  metadata, or all bioinformatics formats.
- Default catalogue path points at the repository `tests/fixtures/labrange/` directory; packaged
  deployments must configure `BIOSECLAB_LABRANGE_FIXTURE_DIR`.
