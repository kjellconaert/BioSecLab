# BioFile Sentinel

BioFile Sentinel provides secure artifact intake, scientific file
identification, bounded archive inspection, format-aware checks, differential parser
comparison, and structured reports. It is an assurance aid, not a malware scanner or a proof
that a file is safe.

## Intake and storage

- `POST /api/v1/artifacts` or `uv run bioseclab artifact ingest <path>` copies one local
  regular file into quarantine. Symlinks, directories, and files above
  `BIOSECLAB_INTAKE_MAX_BYTES` are rejected.
- Intake streams the bytes, computes SHA-256, and creates a deterministic ID
  `artifact-<first 32 hex chars of sha256>`. The original source file is never modified or
  executed.
- Display names are sanitized for reporting only. Storage paths are derived from the digest
  and never contain user-provided filenames.
- The store layout under `$BIOSECLAB_DATA_DIR/artifact-store/` is:
  - `quarantine/sha256/<aa>/<digest>`: immutable original bytes, read-only (`0400`).
  - `working/`: disposable per-analysis copies used for inspection and tool inputs.
  - `approved/`: Gate-approved artifacts.
  - `exports/`: reserved for later export bundles.
- Re-ingesting the same bytes returns the existing artifact record and does not duplicate
  storage.
- The intake record stores the artifact ID, original display filename, size, SHA-256,
  created timestamp, source/context metadata (redacted), storage namespace/key, and intake
  limit. Intake and analysis write append-only audit events.

## Identification

Identification uses extension clues, magic bytes, bounded content probes, and archive
signatures. Content clues take priority over extension. Mismatches produce a
`FORMAT_EXTENSION_MISMATCH` or `FORMAT_COMPRESSION_MISMATCH` finding instead of trusting the
extension.

Supported scientific formats are FASTQ, FASTA, VCF 4.x, and BAM (BGZF-compressed). Gzip,
bzip2, and xz wrappers are recognized. ZIP, TAR, gzip, bzip2, and xz archives are sent to the
bounded archive inspector. Scripts, installers, macros, and container/executable signatures
are flagged as `ACTIVE_CONTENT` for review; they are never executed, installed, or opened by
native applications.

Unsupported or unidentified formats return `NOT_RUN` or `NEEDS_REVIEW`, never `PASS`. When
content is unidentified but the extension suggests a supported format, the matching
structural parser may run as an extension candidate; the identification remains `UNKNOWN`
and the report records that the extension is not trusted.

## Built-in structural checks

The built-in parsers use only the Python standard library and enforce bounded decompression,
line length, and record counts.

| Format | Initial checks |
|---|---|
| FASTQ | Strict four-line records, `@` and `+` markers, non-empty sequence, matching sequence/quality lengths, valid quality characters, plausible base composition and mean quality. |
| FASTA | Header and sequence structure, valid sequence alphabet, record count, simple complexity/composition plausibility warnings. |
| VCF | `##fileformat=VCFv4.x`, column header, column count, numeric POS, REF/ALT bases, QUAL, FILTER, INFO syntax, basic FORMAT/sample checks, duplicate header warnings. |
| BAM | BGZF block CRC/ISIZE validation and EOF marker, `BAM\x01` magic, header text and reference dictionary, record bounds, CIGAR references, sequence/quality lengths, auxiliary field bounds, unmapped/high-N plausibility warnings. |

Checks distinguish five finding categories: `INTEGRITY`, `IDENTIFICATION`,
`FORMAT_VALIDITY`, `SCIENTIFIC_PLAUSIBILITY`, and `SECURITY`. They are separate and not
interchangeable.

## Bounded archive inspection

Archives are inspected in memory without extracting entries to disk. Supported containers
are ZIP, TAR, gzip, bzip2, xz, and nested archives of those types. The inspector checks:

- path traversal (`..`), absolute paths, symlinks, hard links, special files, and duplicate
  normalized names;
- entry count, nesting depth, per-entry expanded size, total expanded size, and compression
  ratio thresholds;
- malformed or truncated archives and corrupt compression;
- excessive nested content and unsupported formats (`ARCHIVE_UNSUPPORTED`,
  `NEEDS_REVIEW`).

Default limits are in `.env.example`: `BIOSECLAB_ARCHIVE_MAX_ENTRIES`,
`BIOSECLAB_ARCHIVE_MAX_NESTING_DEPTH`, `BIOSECLAB_ARCHIVE_MAX_ENTRY_BYTES`,
`BIOSECLAB_ARCHIVE_MAX_EXPANDED_BYTES`, and `BIOSECLAB_ARCHIVE_MAX_COMPRESSION_RATIO`.
The inspector does not provide a general extraction feature.

## Optional external validators

External tools run only when the execution mode is local and the tool is on
`BIOSECLAB_EXECUTION_ALLOWED_EXECUTABLES`. All calls use argument arrays through the safe
execution boundary with a disposable workspace, read-only input copy, timeout, output limit,
cleanup, and structured evidence.

| Tool | Use | Version command | Arguments | Declared shared dependency |
|---|---|---|---|---|
| `file` | Optional libmagic MIME clue | `--version` | `--brief --mime-type <input>` | `libmagic` |
| `gzip` | Optional gzip integrity check | `--version` | `-t <input>` | `zlib` |
| `seqkit` | FASTQ/FASTA record count validation | `version` | `stats -T <input>` | `seqkit-go` |
| `bcftools` | VCF record count validation | `--version` | `stats <input>` | `htslib` |
| `samtools` | BAM alignment count validation | `--version` | `view -c <input>` | `htslib` |

For every external check, evidence records the tool name, captured version, configuration
(arguments, limits, execution mode), exit status, runtime, redacted stdout/stderr excerpts,
cleanup state, and references to the version-check evidence. A missing allow-listed tool is
`NOT_RUN` with `TOOL_NOT_ALLOWED`; it is not a pass.

Podman mode returns `NOT_RUN` for these adapters because no container image mapping is
configured yet. The built-in parsers still run locally.

## Differential parser comparison

For each supported format, the built-in observation is compared with compatible external
observations on normalized fields: `valid`, `record_count`, and `header_present` where
reported. The result records agreements, disagreements, warnings, missing coverage, and an
independence assessment based on declared shared parser dependencies. For example,
`samtools` and `bcftools` both declare `htslib`, so they are not described as independent
when compared directly. This is metadata-based, not a full build or linking audit.

Disagreement produces `PARSER_DISAGREEMENT` with status `NEEDS_REVIEW`. It is evidence for
review, not proof of a vulnerability, and majority vote does not establish the correct
interpretation. Missing compatible parsers produce `PARSER_COVERAGE_MISSING` (`NOT_RUN`);
missing external coverage for a supported format makes the overall result `WARNING` with
`VALIDATION_COVERAGE_PARTIAL`.

## Result aggregation and reports

Result states are `PASS`, `WARNING`, `FAIL`, `ERROR`, `NOT_RUN`, and `NEEDS_REVIEW`.
Precedence is visible in the report: `FAIL` overrides `ERROR`, which overrides
`NEEDS_REVIEW`, then `WARNING`, then `NOT_RUN`/`PASS` as applicable. Missing coverage is
never reported as `PASS`.

Every finding has a stable code, category, severity, status, message/explanation, affected
`artifact_sha256`, and evidence references. Reports are assembled from persisted
`AnalysisRun`, `EvidenceRecord`, and `Finding` rows:

- JSON report: `GET /api/v1/analyses/{analysis_run_id}/report` or
  `uv run bioseclab sentinel analyze <artifact-id>`.
- HTML report: `GET /api/v1/analyses/{analysis_run_id}/report.html` or `--report-html`.
  Untrusted values are HTML-escaped, scripts/styles are restricted by a strict CSP header and
  meta tag, and reports state that passing checks do not prove safety.

## API and CLI quick reference

| Action | API | CLI |
|---|---|---|
| Intake | `POST /api/v1/artifacts` with `{"path": "..."}` | `bioseclab artifact ingest <path>` |
| Get artifact | `GET /api/v1/artifacts/{artifact_id}` | - |
| Submit analysis job | `POST /api/v1/artifacts/{artifact_id}/analyses` | `bioseclab sentinel analyze <artifact_id>` (synchronous) |
| Get job | `GET /api/v1/jobs/{job_id}` | - |
| Get analysis | `GET /api/v1/analyses/{analysis_run_id}` | - |
| JSON report | `GET /api/v1/analyses/{analysis_run_id}/report` | stdout or `--report-json` |
| HTML report | `GET /api/v1/analyses/{analysis_run_id}/report.html` | `--report-html` |

Use `--context KEY=VALUE` with `artifact ingest` for non-secret synthetic context. Secrets in
context values are redacted before storage, but do not put real secrets in files or metadata.

## Manual smoke test

```bash
export BIOSECLAB_DATA_DIR=/tmp/bioseclab-smoke
export BIOSECLAB_DATABASE_URL=sqlite:////tmp/bioseclab-smoke/bioseclab.sqlite3
uv run bioseclab artifact ingest tests/fixtures/sentinel/valid.fastq
uv run bioseclab sentinel analyze <artifact-id> --report-html /tmp/sentinel-report.html
uv run bioseclab serve --host 127.0.0.1 --port 8000
```

Without an allow-listed external validator, valid FASTQ returns `WARNING` with
`VALIDATION_COVERAGE_PARTIAL`; this is expected. With `BIOSECLAB_EXECUTION_ALLOWED_EXECUTABLES`
set to include an installed tool, the corresponding external check runs and records version
and execution evidence.

## Current limits

See `docs/limitations.md` for the full list. Key limits: built-in checks are initial strict
structural checks, not full specification conformance; scientific plausibility heuristics
are simple; real `seqkit`, `bcftools`, and `samtools` binaries were not available during
release testing, so adapter execution and parser disagreement/timeout tests use
synthetic executable stubs; Podman adapter execution is not wired; archive extraction is not
implemented; active-content detection is signature/extension based; and no result proves a
file is safe or scientifically correct.
