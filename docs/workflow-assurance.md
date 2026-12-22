# Workflow Assurance

Workflow Assurance is a read-only importer for completed workflow run directories. It
does not schedule, execute, or replace Nextflow, Snakemake, Galaxy, or any other workflow
manager. It reads metadata, reports, logs, and bounded files from a run directory, stores
evidence and provenance, and never executes workflow definitions, Snakefiles, shell
commands, or containers.

## Supported adapters

| Platform | Read-only inputs (bounded) |
|---|---|
| Nextflow | `run-metadata.json` or `bioseclab-run.json`; `nextflow.config`; `params.json`, `params.yaml`, `params.yml`; `pipeline_info/params_*.json`; `pipeline_info/software_versions.yml` or `.json`; `pipeline_info/execution_trace.txt`, `pipeline_info/trace.txt`, or `trace.txt`; `.nextflow.log` or `nextflow.log`; `main.nf`; `inputs/`, `outputs/`, `references/`; `inputs.json`, `outputs.json`, `references.json`. |
| Snakemake | `run-metadata.json` or `bioseclab-run.json`; `config.yaml`, `config.yml`, `config.json` (also under `workflow/` or `config/`); `params.yaml`, `params.yml`, `params.json`; `software_versions.yml` or `.json`; `.snakemake/metadata/*.json`; `.snakemake/log/*.log`; `Snakefile` or `workflow/Snakefile`; `inputs/`, `outputs/`, `references/`; manifest JSON files. |

Adapters reject symlinks and non-regular files, never follow directory symlinks, and enforce
`BIOSECLAB_WORKFLOW_MAX_FILE_BYTES`, `BIOSECLAB_WORKFLOW_MAX_FILES`, and
`BIOSECLAB_WORKFLOW_LOG_EXCERPT_CHARS`. A single run directory is treated as untrusted
input. Missing files are normal; malformed JSON or YAML is reported as a warning or missing
field rather than guessed.

`run-metadata.json` is an optional explicit summary format that can provide `platform`,
`workflow_name`, `workflow` (nested name/revision), `source_revision`, `exit_status`,
`started_at`, `completed_at`, `params`, `config`, `tools`, `containers`, `references`,
`tasks`, `inputs`, `outputs`, `execution`, and `context` fields. Explicit metadata takes
precedence over log-derived fallbacks. Log-derived values are marked as inferred.

## Captured fields

`WorkflowRun` stores:

- platform, workflow name, source revision, configuration fingerprint, parameter
  fingerprint, exit status, start/completion timestamps, import timestamp;
- input and output artifact SHA-256 digests where available;
- missing fields and `metadata` containing `workflow_definition`, `tools`, `containers`,
  `references`, `input_artifacts`, `output_artifacts`, `tasks`, redacted `parameters`,
  bounded `execution` metadata (sources, log excerpts, warnings), parse errors,
  `inferred_fields`, and serialized provenance nodes.

Configuration and parameter fingerprints are SHA-256 digests over redacted JSON/text
representations, so changing a secret value does not expose it in the fingerprint input,
metadata, report, audit event, or log excerpt. Secret redaction uses key-name matching,
credential text patterns, and private-key block patterns. Redaction is best effort:
unknown secret formats can still pass through, so do not place secrets in run metadata or
logs.

Container references are normalized with tag and digest. A container without
`@sha256:<64 hex>` / `digest` is kept but marked unpinned and adds `container_digests` to
missing fields. Tools without versions add `tool_versions`; references without identity or
digest add `reference_identities`.

## Provenance graph

Every import stores `ProvenanceEdge` rows and a node list in the workflow run metadata.
Nodes use these types: `artifact`, `workflow`, `task`, `tool`, `environment`, `output`,
`reference`, and `other`.

Relations include:

- input artifact -> workflow definition: `consumed_by`
- workflow definition -> workflow run: `instantiated_as`
- workflow run -> task: `contains_task`
- task -> tool: `uses_tool`
- task -> environment: `runs_in`
- tool -> environment: `available_in`
- workflow definition -> tool/environment/reference: `declares_tool`,
  `declares_environment`, `uses_reference`
- workflow run -> output: `produces_output`
- task -> output: `produces`

Edges have an `inferred` flag. Inferred links are explicit guesses, for example a task tool
name taken from a process or rule name when no tool field exists, or `environment:local`
when no container/environment is recorded. Inferred fields are also listed in
`inferred_fields`. A traversal from any node can be run in either direction; with a target
it returns a shortest path, and without a target it returns the connected component.

## Missing evidence and reproducibility

Each import creates one `EvidenceRecord` with check `workflow.import`, plugin
`bioseclab.workflow-assurance` version `0.1.0`. Its result is:

- `PASS` when all tracked fields are present with no inferred links;
- `WARNING` when fields are missing or links are inferred;
- `ERROR` when parsing problems are recorded.

Every report and evidence record states `reproducibility_status = "NOT_ASSESSED"` and:

> Imported provenance fields do not demonstrate reproducibility. Reproducibility needs a
> controlled re-execution comparison and is not assessed by this import.

Presence of fields is not proof that a workflow can be reproduced, that a tool version was
actually used as declared, or that outputs are correct.

## API and CLI quick reference

| Action | API | CLI |
|---|---|---|
| Import a run directory | `POST /api/v1/workflows/import` with `{"path": "..."}` | `bioseclab workflow import <dir> [--platform nextflow\|snakemake]` |
| List runs | `GET /api/v1/workflows` | `bioseclab workflow list` |
| Get run | `GET /api/v1/workflows/{workflow_run_id}` | - |
| Get import report | `GET /api/v1/workflows/{workflow_run_id}/report` | `bioseclab workflow report <workflow_run_id>` |
| Get provenance graph | `GET /api/v1/workflows/{workflow_run_id}/provenance` | `bioseclab workflow provenance <workflow_run_id>` |
| Trace path or component | `GET /api/v1/workflows/{workflow_run_id}/trace?start=...&target=...` | `bioseclab workflow trace <workflow_run_id> --start ... [--target ...]` |

Example:

```bash
uv run bioseclab workflow import tests/fixtures/workflow/nextflow_complete
uv run bioseclab workflow provenance <workflow_run_id>
uv run bioseclab workflow trace <workflow_run_id> \
  --start artifact:sha256:<digest> --target output:sha256:<digest>
```

Use `--context KEY=VALUE` to attach import context. Context values pass through redaction
before audit storage.

## Current limits

- Adapters cover Nextflow and Snakemake metadata conventions and an explicit
  `run-metadata.json` contract. Other workflow managers and alternate report formats need
  new read-only adapters.
- Task inputs are recorded at task level but top-level run input/output artifacts come
  from run metadata, manifests, and `inputs/`/`outputs/` directories.
- Container image digests are captured only when they appear in metadata, configuration,
  logs, or trace columns; registry resolution is never performed (fully offline).
- Log parsing uses bounded patterns and can miss unusual log formats. Those values stay
  missing instead of becoming guesses.
- Reproducibility is deliberately out of scope for this module.
