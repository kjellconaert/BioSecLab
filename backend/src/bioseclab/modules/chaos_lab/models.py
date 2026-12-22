"""Versioned Pipeline Chaos Lab scenario plugin and experiment result contracts."""

from __future__ import annotations

from typing import Final, Literal

from pydantic import AwareDatetime, Field, JsonValue

from bioseclab.domain import (
    SCHEMA_VERSION,
    ContractModel,
    Experiment,
    PluginId,
    ResourceBudget,
    ResultState,
    SchemaVersion,
    SemVer,
    Sha256Digest,
)
from bioseclab.execution import BackendKind, ExecutionOutput, IsolationLevel

CHAOS_REPORT_SCHEMA_VERSION: SchemaVersion = SCHEMA_VERSION
CHAOS_PLUGIN_PREFIX = "bioseclab.chaos"
CHAOS_PLUGIN_VERSION = "1.0.0"
CHAOS_SCENARIO_CONTRACT_VERSION = "1.0"
CHAOS_DEFAULT_SEED = 20_261_220
CHAOS_TARGET_ID: Final[Literal["labrange-python-demo"]] = "labrange-python-demo"
CHAOS_NOTICE = (
    "SYNTHETIC CHAOS EXPERIMENT ONLY. Faults are applied only to disposable copies of "
    "LabRange synthetic fixtures. Results do not prove a workflow is safe or correct."
)
CHAOS_LIMITATIONS = [
    "Chaos Lab results describe one deterministic synthetic scenario and do not prove safety, "
    "correctness, or production resilience.",
    "Faults affect only disposable workspaces; original fixtures, repositories, and host "
    "configuration are never modified.",
    "Local subprocess execution provides weak isolation: host network is not blocked and CPU "
    "or memory budgets are checked in the example pipeline rather than enforced by the host.",
    "Container execution uses rootless Podman with no network and cgroup limits, but containers "
    "are a defence layer, not proof of complete isolation.",
    "Wall-clock durations vary between runs and are excluded from deterministic differences.",
]


class ScenarioMutation(ContractModel):
    kind: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1, max_length=1000)
    affected_paths: list[str] = Field(default_factory=list)


class ScenarioExpectation(ContractModel):
    expected_fault_exit: Literal["zero", "nonzero", "cancelled"]
    expected_error_codes: list[str] = Field(default_factory=list)
    expect_fault_outputs: bool = False
    expect_output_difference: bool = True
    expect_log_difference: bool = True
    expect_metric_difference: bool = True
    description: str = Field(min_length=1, max_length=1000)


class ScenarioDefinition(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    scenario_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,63}$")
    scenario_version: SemVer
    plugin_id: PluginId
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=2000)
    safety_classification: Literal["operational_data_integrity"] = "operational_data_integrity"
    deterministic_seed_required: Literal[True] = True
    target_selectors: list[str] = Field(min_length=1)
    preconditions: list[str] = Field(min_length=1)
    mutation: ScenarioMutation
    allowed_scope: list[str] = Field(min_length=1)
    resource_budget: ResourceBudget
    expected_observation: ScenarioExpectation
    cleanup_procedure: list[str] = Field(min_length=1)
    synthetic_only: Literal[True] = True
    network_required: Literal[False] = False


class ExperimentRequest(ContractModel):
    scenario_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,63}$")
    seed: int = Field(default=CHAOS_DEFAULT_SEED, ge=0, le=2_147_483_647)
    target_id: Literal["labrange-python-demo"] = CHAOS_TARGET_ID
    mode: Literal["synthetic"] = "synthetic"
    actor: str = Field(default="local-operator", min_length=1, max_length=128)


class KillSwitchState(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    synthetic: Literal[True] = True
    active: bool
    reason: str | None = Field(default=None, max_length=500)
    activated_at: AwareDatetime | None = None
    file_backed: Literal[True] = True
    fail_closed: Literal[True] = True


class ResourceUsage(ContractModel):
    timeout_seconds: float
    cpu_count: float
    memory_mb: int
    pids_limit: int
    max_output_bytes: int
    duration_seconds: float = Field(ge=0.0)
    stdout_bytes: int = Field(ge=0)
    stderr_bytes: int = Field(ge=0)
    output_count: int = Field(ge=0)
    output_total_bytes: int = Field(ge=0)
    timed_out: bool
    cancelled: bool


class RunObservation(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    synthetic: Literal[True] = True
    phase: Literal["baseline", "faulted", "recovery"]
    job_id: str
    backend: BackendKind
    isolation_level: IsolationLevel
    isolation_warning: str | None = None
    exit_code: int | None
    timed_out: bool
    cancelled: bool
    duration_seconds: float = Field(ge=0.0)
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    log_sha256: Sha256Digest
    outputs: list[ExecutionOutput] = Field(default_factory=list)
    metrics: dict[str, JsonValue] | None = None
    error_code: str | None = None
    resource_usage: ResourceUsage
    cleanup_ok: bool


class TargetDescriptor(ContractModel):
    target_id: Literal["labrange-python-demo"] = CHAOS_TARGET_ID
    synthetic: Literal[True] = True
    description: str = Field(min_length=1, max_length=500)
    fixture_catalogue_id: str = Field(min_length=1, max_length=128)
    fixture_catalogue_version: str = Field(min_length=1, max_length=64)
    fixture_seed: int = Field(ge=0)
    pipeline_fixture_sha256: Sha256Digest
    input_fixture_digests: dict[str, str] = Field(default_factory=dict)


class ExecutionEnvironment(ContractModel):
    synthetic: Literal[True] = True
    mode: Literal["synthetic"] = "synthetic"
    backend: BackendKind
    isolation_level: IsolationLevel
    isolation_warning: str | None = None
    network_policy: str
    non_root_execution: str
    runtime: str
    target: str


class RecoveryBehaviour(ContractModel):
    clean_retry_exit_code: int | None
    clean_retry_matches_baseline_outputs: bool
    clean_retry_matches_baseline_metrics: bool
    clean_retry_matches_baseline_logs: bool
    workspace_cleaned: bool
    originals_unchanged: bool
    recovery_succeeded: bool


class ExperimentReport(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    report_type: Literal["chaos_experiment"] = "chaos_experiment"
    synthetic: Literal[True] = True
    notice: str = CHAOS_NOTICE
    generated_at: AwareDatetime
    experiment: Experiment
    scenario: ScenarioDefinition
    target: TargetDescriptor
    environment: ExecutionEnvironment
    declared_limits: ResourceBudget
    faulted_limits: ResourceBudget
    baseline: RunObservation
    faulted: RunObservation
    recovery: RunObservation
    differences: dict[str, JsonValue] = Field(default_factory=dict)
    recovery_behaviour: RecoveryBehaviour
    cleanup_outcome: str = Field(min_length=1, max_length=512)
    originals_unchanged: bool
    result_state: ResultState
    limitations: list[str] = Field(default_factory=list)
