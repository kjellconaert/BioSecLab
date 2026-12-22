# Pipeline Chaos Lab

- **Date:** 2026-12-20
- **Status:** Implemented for synthetic LabRange targets only

Pipeline Chaos Lab runs deterministic, bounded operational and data-integrity fault experiments
against disposable copies of synthetic fixtures. It is not an exploit tool and does not run
malware, biologically functional harmful material, or host-configuration changes.

## Safety model

- **Synthetic-only default.** The only registered target is `labrange-python-demo`, backed by
  the immutable LabRange fixture catalogue. Request mode must be `synthetic`; any other target
  or mode fails validation.
- **Disposable copies only.** Each experiment stages fresh copies of the required fixtures in a
  private per-experiment workspace under `<data_dir>/chaos-workspaces/`. Originals are verified
  before and after using catalogue digests. No experiment writes to repository fixtures, source
  workflows, production data, shared infrastructure, or host settings.
- **One fault per experiment.** The baseline and recovery runs use fresh, clean input copies.
  Only the faulted copy receives exactly one scenario mutation.
- **No shell strings.** Execution uses the shared execution boundary with explicit executable
  or container arguments, bounded output capture, timeouts, and process-group termination.
- **Kill switch.** The file-backed kill switch blocks new experiments and cancels active runs.
  It fails closed when the switch file is unreadable, oversized, malformed, or not a regular
  file (including a symlink). Default path: `<data_dir>/chaos-kill-switch.json`.

## Versioned scenario plugins

Each scenario is a built-in `PluginDescriptor` with capability `fault_scenario`, plugin ID
`bioseclab.chaos.<scenario-id>`, version `1.0.0`, no network requirement, and the shared
declared resource budget. A scenario definition records seed requirement, target selectors,
preconditions, mutation description, allowed scope, budget, timeout, expected observation, and
cleanup procedure.

| Scenario ID | Mutation (disposable copy only) | Expected faulted observation |
|---|---|---|
| `missing-input` | Remove `reads.fastq` from the faulted input copy. | Nonzero exit, error `MISSING_INPUT`, no outputs. |
| `truncated-input-copy` | Remove trailing bytes from `reads.fastq`. | Nonzero exit, error `FASTQ_INCOMPLETE`, no outputs. |
| `altered-non-sensitive-metadata` | Change only the synthetic panel label in `metadata.json`. | Zero exit; output hashes, logs, and the synthetic metric `panel` differ from baseline. |
| `unavailable-test-reference` | Remove `reference.fasta` from the faulted input copy. | Nonzero exit, error `MISSING_REFERENCE`, no outputs. |
| `corrupted-intermediate-copy` | Replace `stage1.json` with a labelled corrupted synthetic marker. | Nonzero exit, error `INTERMEDIATE_MISMATCH`, no outputs. |
| `tool-unavailable` | Omit `synthetic_aligner.py` from the faulted input copy/container input mount. | Nonzero exit, error `TOOL_UNAVAILABLE`, no outputs. |
| `bounded-resource-restriction` | Reduce the faulted budget to 0.5 CPU and 32 MB memory; keep workflow, inputs, timeout, and other limits. | Nonzero exit, error `RESOURCE_LIMIT_INSUFFICIENT`, no outputs. |
| `cancel-interrupted-run` | Arm a 10-second synthetic cancellation window and request cancellation after 0.15 seconds. | Run is terminated with `cancelled=true` and no outputs; no process remains. |

No scenario applies exploit payloads, malware, or harmful biological material.

## Experiment lifecycle and comparison

1. Verify the LabRange catalogue and capture fixture digests.
2. Create a private experiment directory with separate baseline, faulted, and recovery input copies.
3. Apply the selected scenario fault only to the faulted copy.
4. Run the known-good baseline on the clean baseline copy under the declared environment and budget.
5. Run the faulted copy under the same declared environment; only the bounded-resource scenario changes CPU/memory limits, and that change is recorded.
6. Run a fresh clean recovery retry under the baseline budget.
7. Compare exit status, cancellation and timeout flags, redacted logs, output existence, output SHA-256 hashes, parsed synthetic scientific summary metrics, resource use, declared limits, error codes, and recovery behaviour.
8. Remove the disposable experiment directory and process workspaces, verify fixture digests again, persist an `Experiment` row, child `Job` rows, one `evidence` record (`check_name="chaos.experiment"`), and a `chaos.experiment` audit event.

An experiment result is `PASS` only when all expectation checks pass: baseline success, expected
fault exit and error code, expected output presence and differences, recovery success, cleanup,
and unchanged originals. It is `FAIL` when the scenario does not meet its expectation and
`ERROR` for interrupted or unexpected execution errors. Exit status alone never decides the result.

Each stored report includes the seed, scenario version and plugin ID, target descriptor,
execution environment, declared limits, faulted limits, baseline/faulted/recovery observations,
differences, recovery behaviour, cleanup outcome, limitations, and an explicit synthetic notice.
Wall-clock durations are excluded from deterministic differences and vary between runs.

## Execution backends and limits

- **Local mode** uses a dedicated trusted Python executable (`sys.executable` by default or
  `BIOSECLAB_CHAOS_PYTHON_EXECUTABLE`) as an explicit allow-list token. This is the default for
  local demos and tests. Isolation is weak: the host network is not blocked, and CPU/memory
  budgets are declared and checked by the trusted synthetic pipeline rather than enforced by the
  host kernel. Every report records this isolation warning.
- **Podman mode** (`BIOSECLAB_EXECUTION_MODE=podman`) requires
  `BIOSECLAB_CHAOS_CONTAINER_IMAGE`, `BIOSECLAB_CHAOS_CONTAINER_DIGEST`, and a matching
  digest-pinned entry in `BIOSECLAB_EXECUTION_ALLOWED_IMAGES`. The shared rootless Podman backend
  applies no network (`--network=none`), non-root execution (`--userns=keep-id`, dropped
  capabilities, no-new-privileges), read-only root and input mounts, bounded CPU/memory/PIDs,
  and timeouts. Container mode has not been integration-tested with a real digest-pinned
  synthetic pipeline image in v0.1.
- Default budget: 10 second timeout, 1 CPU, 128 MB memory, 32 PIDs, 65,536 captured output bytes.
  Output capture is bounded; stdout/stderr and output hashes are collected before cleanup.
- Child subprocesses use a dedicated process group. Timeout, cancellation, and kill-switch
  handling terminate the group and clean workspaces.

## Python and Nextflow examples

- Trusted synthetic Python pipeline: `examples/labrange/synthetic_pipeline.py` (catalogue copy:
  `tests/fixtures/labrange/pipeline/synthetic_pipeline.py`).
- Toy synthetic aligner: `examples/labrange/synthetic_aligner.py`.
- Tiny Nextflow workflow using only synthetic data: `examples/labrange/main.nf`,
  `examples/labrange/nextflow.config`, and `examples/labrange/sample_sheet.csv`.

Nextflow is not bundled with BioSecLab. The Nextflow example and its
synthetic completed-run fixture (`tests/fixtures/labrange/workflow_run/`) are read-only
examples/fixtures; Chaos Lab executes the trusted Python pipeline only.

## CLI

```bash
uv run bioseclab chaos scenarios
uv run bioseclab chaos run truncated-input-copy --seed 20261220 --report-json chaos-report.json
uv run bioseclab chaos list
uv run bioseclab chaos show <experiment-id>
uv run bioseclab chaos report <experiment-id>
uv run bioseclab chaos kill-switch --reason "Operator stop"
uv run bioseclab chaos kill-switch-reset
```

`chaos run` exits 1 when the experiment does not pass or errors. The full report is written to
stdout as JSON and optionally to `--report-json`.

## API

All routes are under `/api/v1`:

- `GET /chaos/scenarios` — list versioned scenario definitions.
- `POST /chaos/experiments` — submit an experiment job (`scenario_id`, optional `seed`,
  `target_id`, `mode`, `actor`); poll `GET /jobs/{job_id}` for result.
- `GET /chaos/experiments` — list stored experiments.
- `GET /chaos/experiments/{id}` — get the stored experiment.
- `GET /chaos/experiments/{id}/report` — get the full evidence-backed report.
- `GET /chaos/kill-switch`, `POST /chaos/kill-switch`, `POST /chaos/kill-switch/reset` — read,
  activate, and reset the kill switch.

Invalid targets/modes are rejected by schema validation. An active or fail-closed kill switch
returns HTTP 409 with error code `CHAOS_KILL_SWITCH_ACTIVE`.

## Tests

`tests/test_chaos_lab.py` covers all eight scenarios end to end, expected error codes, altered
metadata success with output/log/metric differences, bounded-resource limits, recovery,
persistence, repeatable fixed-seed comparison results (excluding IDs/timings), unchanged
original fixture digests, empty workspace cleanup, invalid target/mode/seed rejection, kill
switch activation/malformed/symlink fail-closed behavior, external cancellation cleanup, API
flow, and CLI commands.

## Limitations

- Results describe one deterministic synthetic scenario and do not prove safety, correctness,
  or production resilience.
- Local mode has weak isolation and does not enforce host cgroups. Podman mode is implemented
  through the shared boundary but has not been run with a real image in v0.1.
- Timing-based fields and job/evidence IDs vary between runs; deterministic comparison fields
  and fixed-seed outputs repeat.
- The kill switch is a local file-backed operator control, not authentication against another
  process running as the same OS user.
- Trusted container images and the shared execution backend are defence layers, not proof of
  complete isolation. See [limitations.md](limitations.md).
