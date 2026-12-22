"""Versioned built-in Chaos Lab scenario plugins.

Every scenario is a safe operational or data-integrity experiment. No scenario contains
exploit payloads, malware, host configuration changes, or biologically functional material.
"""

from __future__ import annotations

import json
import random
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from bioseclab.domain import ResourceBudget
from bioseclab.modules.chaos_lab.errors import ChaosScenarioNotFoundError, ChaosTargetError
from bioseclab.modules.chaos_lab.models import (
    CHAOS_PLUGIN_PREFIX,
    CHAOS_PLUGIN_VERSION,
    CHAOS_TARGET_ID,
    ScenarioDefinition,
    ScenarioExpectation,
    ScenarioMutation,
)

COMMON_SCOPE = [
    "disposable_workspace_only",
    "synthetic_labrange_fixtures_only",
    "no_network_default",
    "no_host_configuration",
]
COMMON_CLEANUP = [
    "Terminate the process group on timeout, cancellation, or kill switch activation.",
    "Remove the disposable baseline, faulted, recovery, and execution workspaces.",
    "Verify LabRange fixture digests remain unchanged after cleanup.",
    "Record cleanup outcome in experiment evidence.",
]


@dataclass(frozen=True)
class ScenarioContext:
    staging_dir: Path
    seed: int
    baseline_budget: ResourceBudget


@dataclass(frozen=True)
class FaultPlan:
    faulted_budget: ResourceBudget
    extra_arguments: tuple[str, ...] = ()
    cancel_window_ms: int = 0
    cancel_after_seconds: float | None = None
    affected_paths: tuple[str, ...] = ()
    mutation_summary: str = ""


def _safe_target(staging_dir: Path, relative: str) -> Path:
    if relative.startswith("/") or "\\" in relative:
        raise ChaosTargetError("Scenario target path must be relative.")
    parts = relative.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ChaosTargetError("Scenario target path contains an unsafe segment.")
    base = staging_dir.resolve()
    candidate = (base / Path(*parts)).resolve(strict=False)
    if not candidate.is_relative_to(base):
        raise ChaosTargetError("Scenario target escapes the disposable staging directory.")
    if candidate.is_symlink():
        raise ChaosTargetError("Scenario target must not be a symlink.")
    return candidate


def _require_regular(staging_dir: Path, relative: str, *, precondition: bool = True) -> Path:
    path = _safe_target(staging_dir, relative)
    if not path.exists():
        message = (
            f"Scenario precondition failed: disposable file '{relative}' is missing."
            if precondition
            else f"Scenario target '{relative}' is missing."
        )
        raise ChaosTargetError(message)
    if path.is_symlink() or not path.is_file():
        raise ChaosTargetError(f"Scenario target '{relative}' must be a regular file.")
    return path


def _remove_copy(staging_dir: Path, relative: str) -> None:
    path = _require_regular(staging_dir, relative)
    path.unlink()


class BuiltinScenario(ABC):
    definition: ScenarioDefinition

    @abstractmethod
    def apply_fault(self, context: ScenarioContext) -> FaultPlan:
        """Apply exactly one fault inside the disposable staging copy."""


def _definition(
    *,
    scenario_id: str,
    title: str,
    description: str,
    budget: ResourceBudget,
    mutation_kind: str,
    mutation_description: str,
    affected_paths: list[str],
    preconditions: list[str],
    expectation: ScenarioExpectation,
    allowed_scope: list[str] | None = None,
) -> ScenarioDefinition:
    return ScenarioDefinition(
        scenario_id=scenario_id,
        scenario_version=CHAOS_PLUGIN_VERSION,
        plugin_id=f"{CHAOS_PLUGIN_PREFIX}.{scenario_id}",
        title=title,
        description=description,
        target_selectors=[CHAOS_TARGET_ID],
        preconditions=preconditions,
        mutation=ScenarioMutation(
            kind=mutation_kind,
            description=mutation_description,
            affected_paths=affected_paths,
        ),
        allowed_scope=allowed_scope or [*COMMON_SCOPE],
        resource_budget=budget,
        expected_observation=expectation,
        cleanup_procedure=[*COMMON_CLEANUP],
    )


class MissingInputScenario(BuiltinScenario):
    def __init__(self, budget: ResourceBudget) -> None:
        self.definition = _definition(
            scenario_id="missing-input",
            title="Missing synthetic input",
            description=(
                "Withhold the declared synthetic reads.fastq input from the faulted disposable "
                "copy and observe whether the workflow fails safely without partial outputs."
            ),
            budget=budget,
            mutation_kind="remove_declared_input",
            mutation_description=(
                "Delete reads.fastq only inside the faulted disposable staging directory."
            ),
            affected_paths=["reads.fastq"],
            preconditions=["LabRange reads.fastq exists in the disposable staging copy."],
            expectation=ScenarioExpectation(
                expected_fault_exit="nonzero",
                expected_error_codes=["MISSING_INPUT"],
                expect_fault_outputs=False,
                description=(
                    "Faulted run exits nonzero with MISSING_INPUT, writes no outputs, and a "
                    "fresh clean retry still reproduces baseline outputs."
                ),
            ),
        )

    def apply_fault(self, context: ScenarioContext) -> FaultPlan:
        _remove_copy(context.staging_dir, "reads.fastq")
        return FaultPlan(
            faulted_budget=context.baseline_budget,
            affected_paths=("reads.fastq",),
            mutation_summary="Removed reads.fastq from the faulted disposable copy.",
        )


class TruncatedInputCopyScenario(BuiltinScenario):
    def __init__(self, budget: ResourceBudget) -> None:
        self.definition = _definition(
            scenario_id="truncated-input-copy",
            title="Truncated synthetic input copy",
            description=(
                "Truncate a seeded fraction of reads.fastq in the faulted disposable copy and "
                "compare failure handling, logs, outputs, and hashes with the baseline."
            ),
            budget=budget,
            mutation_kind="truncate_copy",
            mutation_description=(
                "Truncate reads.fastq in the faulted disposable copy to 60-69 percent of its "
                "size, using Python random.Random(seed) for the deterministic fraction."
            ),
            affected_paths=["reads.fastq"],
            preconditions=["LabRange reads.fastq exists in the disposable staging copy."],
            expectation=ScenarioExpectation(
                expected_fault_exit="nonzero",
                expected_error_codes=[
                    "FASTQ_INCOMPLETE",
                    "FASTQ_INVALID",
                    "INTERMEDIATE_MISMATCH",
                ],
                expect_fault_outputs=False,
                description=(
                    "Faulted run exits nonzero with a FASTQ or intermediate mismatch error, "
                    "writes no outputs, and a fresh clean retry reproduces baseline outputs."
                ),
            ),
        )

    def apply_fault(self, context: ScenarioContext) -> FaultPlan:
        path = _require_regular(context.staging_dir, "reads.fastq")
        data = path.read_bytes()
        rng = random.Random(context.seed)
        fraction = 0.60 + rng.randrange(0, 10) / 100.0
        new_length = min(len(data) - 1, max(1, int(len(data) * fraction)))
        path.write_bytes(data[:new_length])
        return FaultPlan(
            faulted_budget=context.baseline_budget,
            affected_paths=("reads.fastq",),
            mutation_summary=(
                f"Truncated reads.fastq copy from {len(data)} to {new_length} bytes "
                f"(seed {context.seed})."
            ),
        )


class AlteredNonSensitiveMetadataScenario(BuiltinScenario):
    def __init__(self, budget: ResourceBudget) -> None:
        self.definition = _definition(
            scenario_id="altered-non-sensitive-metadata",
            title="Altered non-sensitive synthetic metadata",
            description=(
                "Alter only the non-sensitive synthetic panel label in metadata.json and verify "
                "that output hashes, logs, and summary metrics expose the change."
            ),
            budget=budget,
            mutation_kind="alter_synthetic_metadata",
            mutation_description=(
                "Change metadata.json panel to SYNTHETIC-PANEL-ALTERED-<seed> with canonical "
                "JSON; no real, personal, or sensitive fields are touched."
            ),
            affected_paths=["metadata.json"],
            preconditions=["LabRange metadata.json declares synthetic=true."],
            expectation=ScenarioExpectation(
                expected_fault_exit="zero",
                expected_error_codes=[],
                expect_fault_outputs=True,
                expect_output_difference=True,
                expect_log_difference=True,
                expect_metric_difference=True,
                description=(
                    "Faulted run completes, but panel metric, log hash, and output hashes differ "
                    "from baseline; recovery retry matches baseline."
                ),
            ),
        )

    def apply_fault(self, context: ScenarioContext) -> FaultPlan:
        path = _require_regular(context.staging_dir, "metadata.json")
        try:
            metadata = json.loads(path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ChaosTargetError("Synthetic metadata fixture is not valid JSON.") from exc
        if not isinstance(metadata, dict) or metadata.get("synthetic") is not True:
            raise ChaosTargetError("Metadata fixture must declare synthetic=true.")
        marker = f"SYNTHETIC-PANEL-ALTERED-{context.seed}"
        metadata["panel"] = marker
        metadata["alteration"] = "labelled-chaos-fault"
        path.write_text(
            json.dumps(metadata, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        return FaultPlan(
            faulted_budget=context.baseline_budget,
            affected_paths=("metadata.json",),
            mutation_summary=f"Changed non-sensitive synthetic metadata panel to {marker}.",
        )


class UnavailableTestReferenceScenario(BuiltinScenario):
    def __init__(self, budget: ResourceBudget) -> None:
        self.definition = _definition(
            scenario_id="unavailable-test-reference",
            title="Unavailable synthetic test reference",
            description=(
                "Withhold the declared synthetic reference.fasta from the faulted disposable "
                "copy and check for a safe missing-reference failure."
            ),
            budget=budget,
            mutation_kind="remove_test_reference",
            mutation_description=(
                "Delete reference.fasta only inside the faulted disposable staging directory."
            ),
            affected_paths=["reference.fasta"],
            preconditions=["LabRange reference.fasta exists in the disposable staging copy."],
            expectation=ScenarioExpectation(
                expected_fault_exit="nonzero",
                expected_error_codes=["MISSING_REFERENCE"],
                expect_fault_outputs=False,
                description=(
                    "Faulted run exits nonzero with MISSING_REFERENCE, writes no outputs, and "
                    "a fresh clean retry reproduces baseline outputs."
                ),
            ),
        )

    def apply_fault(self, context: ScenarioContext) -> FaultPlan:
        _remove_copy(context.staging_dir, "reference.fasta")
        return FaultPlan(
            faulted_budget=context.baseline_budget,
            affected_paths=("reference.fasta",),
            mutation_summary="Removed reference.fasta from the faulted disposable copy.",
        )


class CorruptedIntermediateCopyScenario(BuiltinScenario):
    def __init__(self, budget: ResourceBudget) -> None:
        self.definition = _definition(
            scenario_id="corrupted-intermediate-copy",
            title="Corrupted synthetic intermediate copy",
            description=(
                "Corrupt stage1.json in the faulted disposable copy and verify that intermediate "
                "digest and count validation rejects it before outputs are written."
            ),
            budget=budget,
            mutation_kind="corrupt_intermediate",
            mutation_description=(
                "Replace stage1.json in the faulted disposable copy with deterministic corrupted "
                "JSON containing the seed and zeroed digests."
            ),
            affected_paths=["stage1.json"],
            preconditions=["LabRange stage1.json exists in the disposable staging copy."],
            expectation=ScenarioExpectation(
                expected_fault_exit="nonzero",
                expected_error_codes=["INTERMEDIATE_MISMATCH"],
                expect_fault_outputs=False,
                description=(
                    "Faulted run exits nonzero with INTERMEDIATE_MISMATCH, writes no outputs, "
                    "and a fresh clean retry reproduces baseline outputs."
                ),
            ),
        )

    def apply_fault(self, context: ScenarioContext) -> FaultPlan:
        path = _require_regular(context.staging_dir, "stage1.json")
        corrupted = {
            "synthetic": True,
            "corrupted": True,
            "fault_seed": context.seed,
            "notice": "LABELLED CHAOS FAULT - corrupted synthetic intermediate copy.",
            "read_count": 0,
            "reads_sha256": "0" * 64,
        }
        path.write_text(
            json.dumps(corrupted, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        return FaultPlan(
            faulted_budget=context.baseline_budget,
            affected_paths=("stage1.json",),
            mutation_summary=(
                f"Corrupted stage1.json in the faulted disposable copy (seed {context.seed})."
            ),
        )


class ToolUnavailableScenario(BuiltinScenario):
    def __init__(self, budget: ResourceBudget) -> None:
        self.definition = _definition(
            scenario_id="tool-unavailable",
            title="Synthetic dependency unavailable in isolated execution",
            description=(
                "Omit the bundled synthetic_aligner tool from the faulted disposable execution "
                "inputs. In container mode this is an unavailable tool in the container input "
                "mount; in local mode the input is absent from the isolated execution workspace."
            ),
            budget=budget,
            mutation_kind="remove_synthetic_tool",
            mutation_description=(
                "Do not provide synthetic_aligner.py to the faulted execution; read and reference "
                "inputs remain unchanged."
            ),
            affected_paths=["synthetic_aligner.py"],
            preconditions=["LabRange tool/synthetic_aligner.py is available to baseline."],
            expectation=ScenarioExpectation(
                expected_fault_exit="nonzero",
                expected_error_codes=["TOOL_UNAVAILABLE"],
                expect_fault_outputs=False,
                description=(
                    "Faulted run exits nonzero with TOOL_UNAVAILABLE, writes no outputs, and a "
                    "fresh clean retry reproduces baseline outputs."
                ),
            ),
        )

    def apply_fault(self, context: ScenarioContext) -> FaultPlan:
        _remove_copy(context.staging_dir, "synthetic_aligner.py")
        return FaultPlan(
            faulted_budget=context.baseline_budget,
            affected_paths=("synthetic_aligner.py",),
            mutation_summary=(
                "Removed synthetic_aligner.py from the faulted disposable execution inputs."
            ),
        )


class BoundedResourceRestrictionScenario(BuiltinScenario):
    def __init__(self, budget: ResourceBudget) -> None:
        self.definition = _definition(
            scenario_id="bounded-resource-restriction",
            title="Bounded CPU and memory restriction",
            description=(
                "Run the faulted copy under a reduced declared CPU and memory budget. Container "
                "mode enforces the budget with rootless Podman cgroup flags; local mode passes "
                "the declared budget to the trusted synthetic pipeline for a deterministic check."
            ),
            budget=budget,
            mutation_kind="reduce_resource_budget",
            mutation_description=(
                "Reduce the faulted execution budget to 0.5 CPU and 32 MB memory while keeping "
                "the workflow, inputs, timeout, and other limits unchanged."
            ),
            affected_paths=[],
            preconditions=[
                "Baseline budget provides at least 0.75 CPU and 48 MB memory for the synthetic "
                "pipeline."
            ],
            expectation=ScenarioExpectation(
                expected_fault_exit="nonzero",
                expected_error_codes=["RESOURCE_LIMIT_INSUFFICIENT"],
                expect_fault_outputs=False,
                description=(
                    "Faulted run exits nonzero with RESOURCE_LIMIT_INSUFFICIENT, writes no "
                    "outputs, and a fresh clean retry with the baseline budget succeeds."
                ),
            ),
        )

    def apply_fault(self, context: ScenarioContext) -> FaultPlan:
        faulted = ResourceBudget.model_validate(
            {
                **context.baseline_budget.model_dump(mode="json"),
                "cpu_count": min(0.5, context.baseline_budget.cpu_count / 2),
                "memory_mb": min(32, max(1, context.baseline_budget.memory_mb // 2)),
            }
        )
        return FaultPlan(
            faulted_budget=faulted,
            affected_paths=(),
            mutation_summary=(
                f"Reduced declared execution budget from {context.baseline_budget.cpu_count:g} "
                f"CPU/{context.baseline_budget.memory_mb} MB to {faulted.cpu_count:g} CPU/"
                f"{faulted.memory_mb} MB."
            ),
        )


class CancelInterruptedRunScenario(BuiltinScenario):
    def __init__(self, budget: ResourceBudget) -> None:
        self.definition = _definition(
            scenario_id="cancel-interrupted-run",
            title="Cancelled or interrupted synthetic run",
            description=(
                "Request cancellation of the faulted synthetic run during a bounded wait window "
                "and verify process-group termination, no outputs, and a clean retry."
            ),
            budget=budget,
            mutation_kind="cancel_run",
            mutation_description=(
                "Request cancellation after 0.15 seconds during a bounded 10-second synthetic "
                "cancellation window; no files, host settings, or repositories are modified."
            ),
            affected_paths=[],
            preconditions=[
                "Baseline synthetic workflow completes normally without cancellation.",
                "Bounded cancellation window fits inside the declared timeout.",
            ],
            expectation=ScenarioExpectation(
                expected_fault_exit="cancelled",
                expected_error_codes=[],
                expect_fault_outputs=False,
                expect_output_difference=True,
                expect_log_difference=True,
                expect_metric_difference=True,
                description=(
                    "Faulted run is cancelled, produces no outputs, cleans its process group and "
                    "workspace, and a fresh clean retry reproduces baseline outputs."
                ),
            ),
        )

    def apply_fault(self, context: ScenarioContext) -> FaultPlan:
        return FaultPlan(
            faulted_budget=context.baseline_budget,
            extra_arguments=("--cancel-window-ms", "10000"),
            cancel_window_ms=10_000,
            cancel_after_seconds=0.15,
            affected_paths=(),
            mutation_summary=(
                "Armed a 10-second synthetic cancellation window and request cancellation "
                "after 0.15 seconds."
            ),
        )


BUILTIN_SCENARIO_CLASSES: tuple[Callable[[ResourceBudget], BuiltinScenario], ...] = (
    MissingInputScenario,
    TruncatedInputCopyScenario,
    AlteredNonSensitiveMetadataScenario,
    UnavailableTestReferenceScenario,
    CorruptedIntermediateCopyScenario,
    ToolUnavailableScenario,
    BoundedResourceRestrictionScenario,
    CancelInterruptedRunScenario,
)


class ScenarioRegistry:
    """Versioned registry of built-in scenario plugins. Registration never executes code."""

    def __init__(self, scenarios: list[BuiltinScenario] | None = None) -> None:
        self._scenarios: dict[str, BuiltinScenario] = {}
        for scenario in scenarios or []:
            self.register(scenario)

    def register(self, scenario: BuiltinScenario) -> None:
        scenario_id = scenario.definition.scenario_id
        if scenario_id in self._scenarios:
            raise ChaosTargetError(f"Scenario '{scenario_id}' is already registered.")
        self._scenarios[scenario_id] = scenario

    def get(self, scenario_id: str) -> BuiltinScenario:
        scenario = self._scenarios.get(scenario_id)
        if scenario is None:
            raise ChaosScenarioNotFoundError(f"Chaos Lab scenario '{scenario_id}' was not found.")
        return scenario

    def list(self) -> list[ScenarioDefinition]:
        return [self._scenarios[key].definition for key in sorted(self._scenarios)]


def build_builtin_scenario_registry(budget: ResourceBudget) -> ScenarioRegistry:
    return ScenarioRegistry([scenario_class(budget) for scenario_class in BUILTIN_SCENARIO_CLASSES])
