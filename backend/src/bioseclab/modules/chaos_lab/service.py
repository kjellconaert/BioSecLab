"""Pipeline Chaos Lab orchestration: baseline, faulted, and recovery runs with evidence."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import sys
import tempfile
import threading
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, cast

from pydantic import JsonValue
from sqlalchemy.orm import Session, sessionmaker

from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.fs import make_tree_removable
from bioseclab.core.jobs import JobCancelled, JobContext, JobHandlerError, JobManager
from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import (
    AuditAction,
    EvidenceRecord,
    Experiment,
    Job,
    JobState,
    ResourceBudget,
    ResultState,
    new_id,
    utc_now,
)
from bioseclab.errors import NotFoundError
from bioseclab.execution import (
    LOCAL_ISOLATION_WARNING,
    PODMAN_ISOLATION_WARNING,
    BackendKind,
    ExecutionInput,
    ExecutionOutput,
    ExecutionRequest,
    ExecutionResult,
    IsolationLevel,
    LocalSubprocessBackend,
    PodmanBackend,
)
from bioseclab.modules.chaos_lab.errors import (
    ChaosError,
    ChaosExecutionError,
    ChaosKillSwitchActiveError,
)
from bioseclab.modules.chaos_lab.kill_switch import ChaosKillSwitch
from bioseclab.modules.chaos_lab.models import (
    CHAOS_LIMITATIONS,
    CHAOS_NOTICE,
    CHAOS_TARGET_ID,
    ExecutionEnvironment,
    ExperimentReport,
    ExperimentRequest,
    KillSwitchState,
    RecoveryBehaviour,
    ResourceUsage,
    RunObservation,
    ScenarioDefinition,
    TargetDescriptor,
)
from bioseclab.modules.chaos_lab.scenarios import (
    BuiltinScenario,
    FaultPlan,
    ScenarioContext,
    ScenarioRegistry,
    build_builtin_scenario_registry,
)
from bioseclab.modules.labrange import (
    FixtureEntry,
    LabRangeCatalogueError,
    LabRangeService,
)
from bioseclab.modules.labrange.catalogue import verify_catalogue
from bioseclab.persistence.database import session_scope
from bioseclab.persistence.repositories import (
    EvidenceRecordRepository,
    ExperimentRepository,
    JobRepository,
)

CHAOS_EXPERIMENT_JOB_TYPE = "chaos.experiment"
CHAOS_CHILD_JOB_TYPE = "chaos.pipeline_run"
PIPELINE_FIXTURE_PATH = "pipeline/synthetic_pipeline.py"
PIPELINE_TARGET_NAME = "synthetic_pipeline.py"
EXPERIMENT_INPUT_FIXTURES: tuple[tuple[str, str], ...] = (
    ("reads.fastq", "reads.fastq"),
    ("sample_sheet.csv", "sample_sheet.csv"),
    ("metadata.json", "metadata.json"),
    ("reference.fasta", "reference.fasta"),
    ("stage1.json", "stage1.json"),
    ("tool/synthetic_aligner.py", "synthetic_aligner.py"),
)
_MAX_EXPERIMENT_FIXTURE_BYTES = 1_048_576
_RunPhase = Literal["baseline", "faulted", "recovery"]

ExecutionBackend = LocalSubprocessBackend | PodmanBackend
ProgressCallback = Callable[[float], None]


def _json_dict(value: Mapping[str, Any]) -> dict[str, JsonValue]:
    return cast("dict[str, JsonValue]", json.loads(json.dumps(value, default=str)))


def _parse_metrics(stdout: str) -> dict[str, JsonValue] | None:
    for line in reversed(stdout.splitlines()):
        if line.startswith("METRICS_JSON: "):
            raw = line[len("METRICS_JSON: ") :].strip()
            try:
                value = json.loads(raw)
            except json.JSONDecodeError:
                return None
            return cast("dict[str, JsonValue]", value) if isinstance(value, dict) else None
    return None


def _parse_error_code(stderr: str) -> str | None:
    for line in stderr.splitlines():
        prefix = "ERROR: "
        if line.startswith(prefix):
            code, separator, _message = line[len(prefix) :].partition(":")
            if separator and code.strip():
                return code.strip()
    return None


def _log_digest(stdout: str, stderr: str) -> str:
    return hashlib.sha256((stdout + "\x00" + stderr).encode("utf-8")).hexdigest()


def _output_map(observation: RunObservation) -> dict[str, str]:
    return {item.path: item.sha256 for item in observation.outputs}


def _changed_keys(
    baseline: Mapping[str, Any] | None, faulted: Mapping[str, Any] | None
) -> list[str]:
    if baseline is None and faulted is None:
        return []
    if baseline is None:
        return sorted(str(key) for key in (faulted or {}))
    if faulted is None:
        return sorted(str(key) for key in baseline)
    keys = sorted(set(baseline) | set(faulted))
    return [key for key in keys if baseline.get(key) != faulted.get(key)]


def _resource_comparison(observation: RunObservation) -> dict[str, JsonValue]:
    usage = observation.resource_usage
    return {
        "timeout_seconds": usage.timeout_seconds,
        "cpu_count": usage.cpu_count,
        "memory_mb": usage.memory_mb,
        "pids_limit": usage.pids_limit,
        "max_output_bytes": usage.max_output_bytes,
        "stdout_bytes": usage.stdout_bytes,
        "stderr_bytes": usage.stderr_bytes,
        "output_count": usage.output_count,
        "output_total_bytes": usage.output_total_bytes,
        "timed_out": usage.timed_out,
        "cancelled": usage.cancelled,
    }


def _remove_tree(directory: Path) -> bool:
    try:
        if not directory.exists():
            return True
        make_tree_removable(directory)
        shutil.rmtree(directory, ignore_errors=False)
        return not directory.exists()
    except OSError:
        return not directory.exists()


class ChaosLabService:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        audit: AuditService,
        settings: Settings,
        labrange: LabRangeService | None = None,
        backend: ExecutionBackend | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._audit = audit
        self._settings = settings
        self._redactor = redactor or SecretRedactor()
        self._labrange = labrange or LabRangeService(settings.labrange_fixture_dir)
        self._kill_switch = ChaosKillSwitch(settings.effective_chaos_kill_switch_file)
        self._workspace_root = settings.chaos_workspace_dir
        self._budget = ResourceBudget(
            timeout_seconds=settings.chaos_default_timeout_seconds,
            cpu_count=settings.chaos_default_cpu_count,
            memory_mb=settings.chaos_default_memory_mb,
            pids_limit=settings.chaos_default_pids_limit,
            max_output_bytes=settings.chaos_default_max_output_bytes,
        )
        self._scenarios: ScenarioRegistry = build_builtin_scenario_registry(self._budget)
        self._local_python_token: str | None = None
        if backend is not None:
            self._backend: ExecutionBackend = backend
            if backend.backend_kind == BackendKind.LOCAL_SUBPROCESS:
                self._local_python_token = settings.chaos_python_executable or sys.executable
        elif settings.execution_mode == "podman":
            self._backend = PodmanBackend(
                settings.allowed_images,
                workspace_root=self._workspace_root,
                redactor=self._redactor,
            )
        else:
            token = settings.chaos_python_executable or sys.executable
            self._local_python_token = token
            self._backend = LocalSubprocessBackend(
                [token],
                workspace_root=self._workspace_root,
                redactor=self._redactor,
            )

    @property
    def labrange(self) -> LabRangeService:
        return self._labrange

    def list_scenarios(self) -> list[ScenarioDefinition]:
        return self._scenarios.list()

    def get_scenario(self, scenario_id: str) -> ScenarioDefinition:
        return self._scenarios.get(scenario_id).definition

    def kill_switch_state(self) -> KillSwitchState:
        return self._kill_switch.status()

    def activate_kill_switch(
        self, reason: str, *, actor: str = "local-operator"
    ) -> KillSwitchState:
        clean_reason = self._redactor.redact_text(reason).strip()[:500] or (
            "Chaos Lab kill switch activated."
        )
        state = self._kill_switch.activate(clean_reason)
        self._audit.record(
            action=AuditAction.CHAOS_KILL_SWITCH,
            actor=actor[:128] or "local-operator",
            entity_type="chaos_kill_switch",
            entity_id="chaos",
            details={"event": "activated", "reason": state.reason or clean_reason},
        )
        return state

    def reset_kill_switch(self, *, actor: str = "local-operator") -> KillSwitchState:
        state = self._kill_switch.reset()
        self._audit.record(
            action=AuditAction.CHAOS_KILL_SWITCH,
            actor=actor[:128] or "local-operator",
            entity_type="chaos_kill_switch",
            entity_id="chaos",
            details={"event": "reset"},
        )
        return state

    def submit_experiment(self, job_manager: JobManager, request: ExperimentRequest) -> Job:
        self._require_kill_switch_inactive()
        self._scenarios.get(request.scenario_id)
        return job_manager.submit(
            CHAOS_EXPERIMENT_JOB_TYPE,
            parameters={
                "scenario_id": request.scenario_id,
                "seed": request.seed,
                "target_id": request.target_id,
                "mode": request.mode,
                "actor": request.actor,
            },
            resource_budget=self._budget,
        )

    def build_job_handler(self) -> Callable[[JobContext], Mapping[str, Any] | None]:
        def handler(context: JobContext) -> Mapping[str, Any] | None:
            scenario_value = context.parameters.get("scenario_id")
            seed_value = context.parameters.get("seed")
            actor_value = context.parameters.get("actor", "local-operator")
            target_value = context.parameters.get("target_id", CHAOS_TARGET_ID)
            mode_value = context.parameters.get("mode", "synthetic")
            if not isinstance(scenario_value, str) or not scenario_value:
                raise JobHandlerError(
                    "CHAOS_INVALID_JOB", "Chaos experiment job requires scenario_id."
                )
            if not isinstance(seed_value, int) or isinstance(seed_value, bool) or seed_value < 0:
                raise JobHandlerError(
                    "CHAOS_INVALID_JOB", "Chaos experiment job requires a non-negative seed."
                )
            actor = actor_value if isinstance(actor_value, str) else "local-operator"
            try:
                report = self.run_experiment(
                    scenario_value,
                    seed=seed_value,
                    target_id=target_value if isinstance(target_value, str) else CHAOS_TARGET_ID,
                    mode=mode_value if isinstance(mode_value, str) else "synthetic",
                    actor=actor,
                    job_id=context.job_id,
                    cancellation_event=context.cancellation_event,
                    progress=context.update_progress,
                )
            except JobCancelled:
                raise
            except ChaosError as exc:
                raise JobHandlerError(exc.code, exc.message) from exc
            except LabRangeCatalogueError as exc:
                raise JobHandlerError(exc.code, exc.message) from exc
            return {
                "experiment_id": report.experiment.experiment_id,
                "scenario_id": report.scenario.scenario_id,
                "scenario_version": report.scenario.scenario_version,
                "seed": report.experiment.seed,
                "synthetic": True,
                "result_state": report.result_state.value,
                "cleanup_outcome": report.cleanup_outcome,
                "originals_unchanged": report.originals_unchanged,
                "baseline_job_id": report.experiment.baseline_job_id,
                "faulted_job_id": report.experiment.faulted_job_id,
                "expected_observation_met": bool(
                    report.differences.get("expected_observation_met", False)
                ),
            }

        return handler

    def list_experiments(self, *, limit: int = 100, offset: int = 0) -> list[Experiment]:
        with session_scope(self._session_factory) as session:
            return ExperimentRepository(session).list(limit=limit, offset=offset)

    def get_experiment(self, experiment_id: str) -> Experiment:
        with session_scope(self._session_factory) as session:
            experiment = ExperimentRepository(session).get(experiment_id)
        if experiment is None:
            raise NotFoundError(f"Experiment '{experiment_id}' was not found.")
        return experiment

    def get_report(self, experiment_id: str) -> ExperimentReport:
        experiment = self.get_experiment(experiment_id)
        evidence_id = experiment.differences.get("evidence_id")
        if not isinstance(evidence_id, str):
            raise ChaosExecutionError(
                "No completed experiment report is stored for this experiment.",
                code="CHAOS_REPORT_UNAVAILABLE",
            )
        with session_scope(self._session_factory) as session:
            evidence = EvidenceRecordRepository(session).get(evidence_id)
        if evidence is None:
            raise ChaosExecutionError(
                "Stored experiment evidence is missing.",
                code="CHAOS_REPORT_UNAVAILABLE",
            )
        details = evidence.details
        try:
            scenario = ScenarioDefinition.model_validate(details["scenario"])
            target = TargetDescriptor.model_validate(details["target"])
            environment = ExecutionEnvironment.model_validate(details["environment"])
            declared_limits = ResourceBudget.model_validate(details["declared_limits"])
            faulted_limits = ResourceBudget.model_validate(details["faulted_limits"])
            baseline = RunObservation.model_validate(details["baseline"])
            faulted = RunObservation.model_validate(details["faulted"])
            recovery = RunObservation.model_validate(details["recovery"])
            recovery_behaviour = RecoveryBehaviour.model_validate(details["recovery_behaviour"])
            raw_limitations = details.get("limitations", [])
            limitations = (
                [str(item) for item in raw_limitations]
                if isinstance(raw_limitations, list)
                else list(CHAOS_LIMITATIONS)
            )
        except (KeyError, ValueError) as exc:
            raise ChaosExecutionError(
                "Stored experiment evidence is incomplete or invalid.",
                code="CHAOS_REPORT_UNAVAILABLE",
            ) from exc
        return ExperimentReport(
            generated_at=experiment.completed_at or experiment.created_at,
            experiment=experiment,
            scenario=scenario,
            target=target,
            environment=environment,
            declared_limits=declared_limits,
            faulted_limits=faulted_limits,
            baseline=baseline,
            faulted=faulted,
            recovery=recovery,
            differences=experiment.differences,
            recovery_behaviour=recovery_behaviour,
            cleanup_outcome=experiment.cleanup_outcome or "cleanup outcome not recorded",
            originals_unchanged=bool(details.get("originals_unchanged", False)),
            result_state=experiment.result_state,
            limitations=limitations,
        )

    def run_experiment(
        self,
        scenario_id: str,
        *,
        seed: int = 20_261_220,
        target_id: str = CHAOS_TARGET_ID,
        mode: str = "synthetic",
        actor: str = "local-operator",
        job_id: str | None = None,
        cancellation_event: threading.Event | None = None,
        progress: ProgressCallback | None = None,
    ) -> ExperimentReport:
        request = ExperimentRequest(
            scenario_id=scenario_id,
            seed=seed,
            target_id=cast("Any", target_id),
            mode=cast("Any", mode),
            actor=actor[:128] or "local-operator",
        )
        self._require_kill_switch_inactive()
        scenario = self._scenarios.get(request.scenario_id)
        definition = scenario.definition
        environment = self._execution_environment()

        before = self._labrange.verify()
        if not before.valid:
            raise ChaosExecutionError(
                "LabRange fixture catalogue failed verification before the experiment: "
                + "; ".join(before.errors[:5]),
                code="LABRANGE_CATALOGUE_INVALID",
            )
        catalogue = self._labrange.get_catalogue()
        fixture_entries = {entry.path: entry for entry in catalogue.fixtures}
        digest_map = before.verified_digests
        required_paths = [
            PIPELINE_FIXTURE_PATH,
            *(relative for relative, _ in EXPERIMENT_INPUT_FIXTURES),
        ]
        missing_digests = [relative for relative in required_paths if relative not in digest_map]
        if missing_digests:
            raise ChaosExecutionError(
                "LabRange catalogue does not provide required experiment fixtures: "
                + ", ".join(missing_digests),
                code="LABRANGE_CATALOGUE_INVALID",
            )
        target = TargetDescriptor(
            description=(
                "LabRange labrange-python-demo: trusted synthetic Python pipeline on disposable "
                "copies of immutable synthetic LabRange fixtures; no real data."
            ),
            fixture_catalogue_id=catalogue.catalogue_id,
            fixture_catalogue_version=catalogue.version,
            fixture_seed=catalogue.seed,
            pipeline_fixture_sha256=digest_map[PIPELINE_FIXTURE_PATH],
            input_fixture_digests={
                relative: digest_map[relative] for relative, _ in EXPERIMENT_INPUT_FIXTURES
            },
        )

        self._workspace_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        experiment_id = new_id()
        created_at = utc_now()
        experiment_root = Path(tempfile.mkdtemp(prefix="experiment-", dir=self._workspace_root))
        os.chmod(experiment_root, 0o700)
        baseline_inputs = experiment_root / "baseline-inputs"
        faulted_inputs = experiment_root / "faulted-inputs"
        recovery_inputs = experiment_root / "recovery-inputs"

        external_event = cancellation_event or threading.Event()
        baseline_observation: RunObservation | None = None
        faulted_observation: RunObservation | None = None
        recovery_observation: RunObservation | None = None
        fault_plan: FaultPlan | None = None
        baseline_job_id: str | None = None
        faulted_job_id: str | None = None
        interrupted_stage: str | None = None
        interruption_exception: Exception | None = None
        unexpected_error: Exception | None = None
        workspace_removed = False

        def _progress(value: float) -> None:
            if progress is not None:
                progress(value)

        def _external_stop() -> tuple[bool, Exception | None]:
            if external_event.is_set():
                return True, JobCancelled()
            kill_state = self._kill_switch.status()
            if kill_state.active:
                return True, ChaosKillSwitchActiveError(
                    "Chaos Lab kill switch is active: "
                    + (kill_state.reason or "no reason recorded.")
                )
            return False, None

        try:
            _progress(5.0)
            self._copy_inputs(baseline_inputs, fixture_entries)
            self._copy_inputs(faulted_inputs, fixture_entries)
            self._copy_inputs(recovery_inputs, fixture_entries)
            fault_plan = scenario.apply_fault(
                ScenarioContext(
                    staging_dir=faulted_inputs,
                    seed=request.seed,
                    baseline_budget=self._budget,
                )
            )

            stopped, reason = _external_stop()
            if stopped:
                interrupted_stage = "before_baseline"
                interruption_exception = reason
            else:
                _progress(15.0)
                baseline_observation = self._execute_pipeline(
                    phase="baseline",
                    staging_dir=baseline_inputs,
                    budget=self._budget,
                    cancel_window_ms=0,
                    cancel_after_seconds=None,
                    external_event=external_event,
                    scenario=scenario,
                    request=request,
                    job_id=job_id,
                )
                baseline_job_id = baseline_observation.job_id
                stopped, reason = _external_stop()
                if stopped:
                    interrupted_stage = "after_baseline"
                    interruption_exception = reason

            if interrupted_stage is None and fault_plan is not None:
                _progress(40.0)
                faulted_observation = self._execute_pipeline(
                    phase="faulted",
                    staging_dir=faulted_inputs,
                    budget=fault_plan.faulted_budget,
                    cancel_window_ms=fault_plan.cancel_window_ms,
                    cancel_after_seconds=fault_plan.cancel_after_seconds,
                    external_event=external_event,
                    scenario=scenario,
                    request=request,
                    job_id=job_id,
                )
                faulted_job_id = faulted_observation.job_id
                stopped, reason = _external_stop()
                if stopped:
                    interrupted_stage = "after_faulted"
                    interruption_exception = reason

            if interrupted_stage is None:
                _progress(70.0)
                recovery_observation = self._execute_pipeline(
                    phase="recovery",
                    staging_dir=recovery_inputs,
                    budget=self._budget,
                    cancel_window_ms=0,
                    cancel_after_seconds=None,
                    external_event=external_event,
                    scenario=scenario,
                    request=request,
                    job_id=job_id,
                )
                stopped, reason = _external_stop()
                if stopped:
                    interrupted_stage = "after_recovery"
                    interruption_exception = reason
            _progress(90.0)
        except Exception as exc:
            unexpected_error = exc
        finally:
            workspace_removed = _remove_tree(experiment_root)

        after = verify_catalogue(self._labrange.root)
        originals_unchanged = (
            before.valid and after.valid and before.verified_digests == after.verified_digests
        )

        if unexpected_error is not None:
            self._persist_incomplete_experiment(
                experiment_id=experiment_id,
                scenario=definition,
                request=request,
                created_at=created_at,
                result_state=ResultState.ERROR,
                baseline_job_id=baseline_job_id,
                faulted_job_id=faulted_job_id,
                stage="execution_error",
                reason=(
                    f"{type(unexpected_error).__name__}: "
                    f"{self._redactor.redact_text(str(unexpected_error))[:500]}"
                ),
                cleanup_ok=workspace_removed,
                actor=request.actor,
            )
            raise unexpected_error

        if (
            interrupted_stage is not None
            or baseline_observation is None
            or faulted_observation is None
            or recovery_observation is None
            or fault_plan is None
        ):
            reason_text = str(interruption_exception) if interruption_exception else "interrupted"
            self._persist_incomplete_experiment(
                experiment_id=experiment_id,
                scenario=definition,
                request=request,
                created_at=created_at,
                result_state=ResultState.ERROR,
                baseline_job_id=baseline_job_id,
                faulted_job_id=faulted_job_id,
                stage=interrupted_stage or "incomplete",
                reason=self._redactor.redact_text(reason_text)[:500],
                cleanup_ok=workspace_removed,
                actor=request.actor,
            )
            if interruption_exception is not None:
                raise interruption_exception
            raise ChaosExecutionError("Chaos experiment did not complete all runs.")

        baseline = baseline_observation
        faulted = faulted_observation
        recovery = recovery_observation

        baseline_outputs = _output_map(baseline)
        faulted_outputs = _output_map(faulted)
        recovery_outputs = _output_map(recovery)
        output_paths_baseline = sorted(baseline_outputs)
        output_paths_faulted = sorted(faulted_outputs)
        output_changed_paths = sorted(
            path
            for path in set(baseline_outputs) | set(faulted_outputs)
            if baseline_outputs.get(path) != faulted_outputs.get(path)
        )
        metrics_changed_keys = _changed_keys(baseline.metrics, faulted.metrics)
        output_difference = baseline_outputs != faulted_outputs
        metric_difference = baseline.metrics != faulted.metrics
        log_difference = baseline.log_sha256 != faulted.log_sha256
        recovery_matches_outputs = recovery_outputs == baseline_outputs
        recovery_matches_metrics = recovery.metrics == baseline.metrics
        recovery_matches_logs = recovery.log_sha256 == baseline.log_sha256
        recovery_exit_ok = (
            recovery.exit_code == 0 and not recovery.cancelled and not recovery.timed_out
        )
        recovery_succeeded = (
            recovery_exit_ok
            and recovery_matches_outputs
            and recovery_matches_metrics
            and recovery_matches_logs
        )
        cleanup_ok = bool(
            workspace_removed and baseline.cleanup_ok and faulted.cleanup_ok and recovery.cleanup_ok
        )
        if cleanup_ok:
            cleanup_outcome = (
                "cleaned: disposable experiment directories and process workspaces removed; "
                "fixture digests unchanged"
                if originals_unchanged
                else (
                    "cleaned: disposable experiment directories removed; "
                    "fixture digest verification failed"
                )
            )
        else:
            cleanup_outcome = (
                "cleanup_incomplete: one or more disposable workspaces could not be removed"
            )
        cleanup_outcome = cleanup_outcome[:512]
        recovery_behaviour = RecoveryBehaviour(
            clean_retry_exit_code=recovery.exit_code,
            clean_retry_matches_baseline_outputs=recovery_matches_outputs,
            clean_retry_matches_baseline_metrics=recovery_matches_metrics,
            clean_retry_matches_baseline_logs=recovery_matches_logs,
            workspace_cleaned=workspace_removed,
            originals_unchanged=originals_unchanged,
            recovery_succeeded=recovery_succeeded,
        )

        expectation = definition.expected_observation
        baseline_ok = (
            baseline.exit_code == 0
            and not baseline.cancelled
            and not baseline.timed_out
            and bool(baseline.outputs)
            and baseline.metrics is not None
        )
        if expectation.expected_fault_exit == "cancelled":
            fault_exit_matches = faulted.cancelled and not faulted.timed_out
        elif expectation.expected_fault_exit == "zero":
            fault_exit_matches = (
                faulted.exit_code == 0 and not faulted.cancelled and not faulted.timed_out
            )
        else:
            code_matches = not expectation.expected_error_codes or (
                faulted.error_code is not None
                and faulted.error_code in expectation.expected_error_codes
            )
            fault_exit_matches = (
                faulted.exit_code not in (None, 0)
                and not faulted.cancelled
                and not faulted.timed_out
                and code_matches
            )
        checks: dict[str, bool] = {
            "baseline_succeeded": baseline_ok,
            "fault_exit_matches_expected": fault_exit_matches,
            "fault_output_presence_matches_expected": (
                bool(faulted.outputs) == expectation.expect_fault_outputs
            ),
            "output_difference_matches_expected": (
                output_difference if expectation.expect_output_difference else not output_difference
            ),
            "log_difference_matches_expected": (
                log_difference if expectation.expect_log_difference else not log_difference
            ),
            "metric_difference_matches_expected": (
                metric_difference if expectation.expect_metric_difference else not metric_difference
            ),
            "error_code_matches_expected": (
                expectation.expected_fault_exit != "nonzero"
                or not expectation.expected_error_codes
                or faulted.error_code in expectation.expected_error_codes
            ),
            "recovery_succeeded": recovery_succeeded,
            "cleanup_succeeded": cleanup_ok,
            "originals_unchanged": originals_unchanged,
        }
        expected_observation_met = all(checks.values())
        result_state = ResultState.PASS if expected_observation_met else ResultState.FAIL
        baseline_budget_values = {
            "timeout_seconds": self._budget.timeout_seconds,
            "cpu_count": self._budget.cpu_count,
            "memory_mb": self._budget.memory_mb,
            "pids_limit": self._budget.pids_limit,
            "max_output_bytes": self._budget.max_output_bytes,
        }
        faulted_budget_values = {
            "timeout_seconds": fault_plan.faulted_budget.timeout_seconds,
            "cpu_count": fault_plan.faulted_budget.cpu_count,
            "memory_mb": fault_plan.faulted_budget.memory_mb,
            "pids_limit": fault_plan.faulted_budget.pids_limit,
            "max_output_bytes": fault_plan.faulted_budget.max_output_bytes,
        }
        differences_raw: dict[str, Any] = {
            "synthetic": True,
            "seed": request.seed,
            "scenario_id": definition.scenario_id,
            "scenario_version": definition.scenario_version,
            "target_id": target.target_id,
            "fault_application": {
                "kind": definition.mutation.kind,
                "description": fault_plan.mutation_summary,
                "affected_paths": list(fault_plan.affected_paths),
                "seed": request.seed,
            },
            "exit_status": {
                "baseline": baseline.exit_code,
                "faulted": faulted.exit_code,
                "recovery": recovery.exit_code,
                "changed": baseline.exit_code != faulted.exit_code,
            },
            "cancelled": {
                "baseline": baseline.cancelled,
                "faulted": faulted.cancelled,
                "changed": baseline.cancelled != faulted.cancelled,
            },
            "timed_out": {
                "baseline": baseline.timed_out,
                "faulted": faulted.timed_out,
                "changed": baseline.timed_out != faulted.timed_out,
            },
            "logs": {
                "baseline_sha256": baseline.log_sha256,
                "faulted_sha256": faulted.log_sha256,
                "recovery_sha256": recovery.log_sha256,
                "changed": log_difference,
            },
            "output_existence": {
                "baseline": output_paths_baseline,
                "faulted": output_paths_faulted,
                "changed": output_paths_baseline != output_paths_faulted,
            },
            "output_hashes": {
                "baseline": baseline_outputs,
                "faulted": faulted_outputs,
                "changed": output_difference,
                "changed_paths": output_changed_paths,
            },
            "metrics": {
                "baseline": baseline.metrics,
                "faulted": faulted.metrics,
                "changed": metric_difference,
                "changed_keys": metrics_changed_keys,
            },
            "resource_usage": {
                "baseline": _resource_comparison(baseline),
                "faulted": _resource_comparison(faulted),
                "limits_changed": baseline_budget_values != faulted_budget_values,
                "output_footprint_changed": (
                    baseline.resource_usage.output_total_bytes
                    != faulted.resource_usage.output_total_bytes
                    or baseline.resource_usage.output_count != faulted.resource_usage.output_count
                ),
            },
            "error_codes": {
                "baseline": baseline.error_code,
                "faulted": faulted.error_code,
                "recovery": recovery.error_code,
            },
            "recovery": {
                "exit_code": recovery.exit_code,
                "matches_baseline_outputs": recovery_matches_outputs,
                "matches_baseline_metrics": recovery_matches_metrics,
                "matches_baseline_logs": recovery_matches_logs,
            },
            "expectations": cast("dict[str, JsonValue]", checks),
            "expected_observation_met": expected_observation_met,
            "cleanup": {
                "experiment_workspace_removed": workspace_removed,
                "baseline_cleanup_ok": baseline.cleanup_ok,
                "faulted_cleanup_ok": faulted.cleanup_ok,
                "recovery_cleanup_ok": recovery.cleanup_ok,
                "cleanup_ok": cleanup_ok,
            },
            "originals_unchanged": originals_unchanged,
        }
        completed_at = max(utc_now(), created_at)
        evidence_id = new_id()
        experiment_differences = dict(differences_raw)
        experiment_differences["evidence_id"] = evidence_id
        limitations = list(CHAOS_LIMITATIONS)
        if baseline.isolation_warning:
            limitations.append(f"Execution isolation warning: {baseline.isolation_warning}")
        experiment = Experiment(
            experiment_id=experiment_id,
            scenario_id=definition.scenario_id,
            scenario_version=definition.scenario_version,
            seed=request.seed,
            target_description=target.description,
            baseline_job_id=baseline.job_id,
            faulted_job_id=faulted.job_id,
            resource_budget=self._budget,
            result_state=result_state,
            differences=_json_dict(experiment_differences),
            cleanup_outcome=cleanup_outcome,
            created_at=created_at,
            completed_at=completed_at,
        )
        evidence_details: dict[str, Any] = {
            "experiment_id": experiment_id,
            "synthetic": True,
            "notice": CHAOS_NOTICE,
            "scenario": definition.model_dump(mode="json"),
            "target": target.model_dump(mode="json"),
            "environment": environment.model_dump(mode="json"),
            "declared_limits": self._budget.model_dump(mode="json"),
            "faulted_limits": fault_plan.faulted_budget.model_dump(mode="json"),
            "baseline": baseline.model_dump(mode="json"),
            "faulted": faulted.model_dump(mode="json"),
            "recovery": recovery.model_dump(mode="json"),
            "recovery_behaviour": recovery_behaviour.model_dump(mode="json"),
            "cleanup_outcome": cleanup_outcome,
            "originals_unchanged": originals_unchanged,
            "limitations": cast("list[JsonValue]", limitations),
            "parent_job_id": job_id,
        }
        evidence = EvidenceRecord(
            evidence_id=evidence_id,
            check_name="chaos.experiment",
            plugin_id=definition.plugin_id,
            plugin_version=definition.scenario_version,
            configuration=_json_dict(
                {
                    "scenario_id": definition.scenario_id,
                    "scenario_version": definition.scenario_version,
                    "plugin_id": definition.plugin_id,
                    "seed": request.seed,
                    "target_id": target.target_id,
                    "mode": request.mode,
                    "synthetic_only": True,
                    "backend": environment.backend.value,
                    "isolation_level": environment.isolation_level.value,
                    "baseline_limits": baseline_budget_values,
                    "faulted_limits": faulted_budget_values,
                }
            ),
            result_state=result_state,
            summary=(
                f"Synthetic Chaos Lab scenario {definition.scenario_id}@"
                f"{definition.scenario_version} with seed {request.seed}: {result_state.value}. "
                "Baseline, one fault, and clean recovery were compared."
            )[:4000],
            details=_json_dict(evidence_details),
            evidence_refs=[baseline.job_id, faulted.job_id, recovery.job_id],
            started_at=created_at,
            completed_at=completed_at,
            limitations=limitations,
            created_at=completed_at,
        )
        with session_scope(self._session_factory) as session:
            ExperimentRepository(session).add(experiment)
            EvidenceRecordRepository(session).add(evidence)
        self._audit.record(
            action=AuditAction.CHAOS_EXPERIMENT,
            actor=request.actor,
            entity_type="experiment",
            entity_id=experiment_id,
            details={
                "synthetic": True,
                "scenario_id": definition.scenario_id,
                "scenario_version": definition.scenario_version,
                "seed": request.seed,
                "result_state": result_state.value,
                "evidence_id": evidence_id,
                "baseline_job_id": baseline.job_id,
                "faulted_job_id": faulted.job_id,
                "recovery_job_id": recovery.job_id,
                "cleanup_ok": cleanup_ok,
                "originals_unchanged": originals_unchanged,
                "parent_job_id": job_id,
            },
            occurred_at=completed_at,
        )
        return ExperimentReport(
            generated_at=completed_at,
            experiment=experiment,
            scenario=definition,
            target=target,
            environment=environment,
            declared_limits=self._budget,
            faulted_limits=fault_plan.faulted_budget,
            baseline=baseline,
            faulted=faulted,
            recovery=recovery,
            differences=experiment.differences,
            recovery_behaviour=recovery_behaviour,
            cleanup_outcome=cleanup_outcome,
            originals_unchanged=originals_unchanged,
            result_state=result_state,
            limitations=limitations,
        )

    def _require_kill_switch_inactive(self) -> None:
        state = self._kill_switch.status()
        if state.active:
            reason = state.reason or "no reason recorded"
            raise ChaosKillSwitchActiveError(
                f"Chaos Lab kill switch is active: {reason}",
            )

    def _execution_environment(self) -> ExecutionEnvironment:
        if self._backend.backend_kind == BackendKind.PODMAN:
            image, digest = self._container_config()
            target = f"{image}@sha256:{digest}"
            return ExecutionEnvironment(
                backend=BackendKind.PODMAN,
                isolation_level=IsolationLevel.ROOTLESS_CONTAINER,
                isolation_warning=PODMAN_ISOLATION_WARNING,
                network_policy="disabled (--network=none)",
                non_root_execution=(
                    "rootless Podman with --userns=keep-id, operator uid:gid, "
                    "--cap-drop ALL, and no-new-privileges"
                ),
                runtime="digest-pinned container running the trusted synthetic Python pipeline",
                target=target,
            )
        return ExecutionEnvironment(
            backend=BackendKind.LOCAL_SUBPROCESS,
            isolation_level=IsolationLevel.PROCESS_LOCAL,
            isolation_warning=LOCAL_ISOLATION_WARNING,
            network_policy=(
                "not blocked by the local subprocess backend; weak isolation warning applies"
            ),
            non_root_execution="operator OS account (non-root expected; not enforced by BioSecLab)",
            runtime=f"trusted built-in Python pipeline under Python {platform.python_version()}",
            target="builtin-python",
        )

    def _container_config(self) -> tuple[str, str]:
        image = self._settings.chaos_container_image
        digest = self._settings.chaos_container_digest
        if not image or not digest:
            raise ChaosExecutionError(
                "Container execution requires BIOSECLAB_CHAOS_CONTAINER_IMAGE and "
                "BIOSECLAB_CHAOS_CONTAINER_DIGEST, plus a matching digest-pinned image in "
                "BIOSECLAB_EXECUTION_ALLOWED_IMAGES.",
                code="CHAOS_CONTAINER_NOT_CONFIGURED",
            )
        return image, digest

    def _copy_inputs(
        self,
        destination: Path,
        fixture_entries: dict[str, FixtureEntry],
    ) -> None:
        destination.mkdir(mode=0o700, parents=False, exist_ok=False)
        for relative, target_name in EXPERIMENT_INPUT_FIXTURES:
            entry = fixture_entries.get(relative)
            if entry is None:
                raise ChaosExecutionError(
                    f"LabRange fixture '{relative}' is not listed in the catalogue.",
                    code="LABRANGE_CATALOGUE_INVALID",
                )
            if entry.size_bytes > _MAX_EXPERIMENT_FIXTURE_BYTES:
                raise ChaosExecutionError(
                    f"LabRange fixture '{relative}' exceeds the synthetic experiment size limit.",
                    code="LABRANGE_FIXTURE_TOO_LARGE",
                )
            source = self._labrange.fixture_path(relative)
            if source.is_symlink() or not source.is_file():
                raise ChaosExecutionError(
                    f"LabRange fixture '{relative}' is not a regular file.",
                    code="LABRANGE_CATALOGUE_INVALID",
                )
            data = source.read_bytes()
            if hashlib.sha256(data).hexdigest() != entry.sha256:
                raise ChaosExecutionError(
                    f"LabRange fixture '{relative}' digest changed while staging.",
                    code="LABRANGE_CATALOGUE_INVALID",
                )
            target = destination / target_name
            target.write_bytes(data)
            os.chmod(target, 0o600)

    def _execution_request(
        self,
        staging_dir: Path,
        budget: ResourceBudget,
        cancel_window_ms: int,
    ) -> ExecutionRequest:
        inputs: list[ExecutionInput] = []
        for path in sorted(staging_dir.iterdir(), key=lambda item: item.name):
            if path.is_symlink() or not path.is_file():
                raise ChaosExecutionError(
                    "Disposable staging directory contains an unexpected non-regular entry.",
                    code="CHAOS_STAGING_INVALID",
                )
            inputs.append(ExecutionInput(source_path=path.resolve(), target_name=path.name))
        pipeline_source = self._labrange.fixture_path(PIPELINE_FIXTURE_PATH)
        inputs.append(ExecutionInput(source_path=pipeline_source, target_name=PIPELINE_TARGET_NAME))
        common_arguments = (
            "--input-dir",
            "{inputs_dir}",
            "--work-dir",
            "{work_dir}",
            "--memory-mb",
            str(budget.memory_mb),
            "--cpu-count",
            f"{budget.cpu_count:g}",
            "--cancel-window-ms",
            str(cancel_window_ms),
        )
        if self._backend.backend_kind == BackendKind.PODMAN:
            image, digest = self._container_config()
            return ExecutionRequest(
                container_image=image,
                container_digest=digest,
                arguments=(
                    "-I",
                    f"/inputs/{PIPELINE_TARGET_NAME}",
                    "--input-dir",
                    "/inputs",
                    "--work-dir",
                    "/workspace",
                    *common_arguments[4:],
                ),
                inputs=tuple(inputs),
                resource_budget=budget,
            )
        token = self._local_python_token or self._settings.chaos_python_executable or sys.executable
        return ExecutionRequest(
            executable=token,
            arguments=(
                "-I",
                f"{{input:{PIPELINE_TARGET_NAME}}}",
                *common_arguments,
            ),
            inputs=tuple(inputs),
            resource_budget=budget,
        )

    def _execute_pipeline(
        self,
        *,
        phase: _RunPhase,
        staging_dir: Path,
        budget: ResourceBudget,
        cancel_window_ms: int,
        cancel_after_seconds: float | None,
        external_event: threading.Event,
        scenario: BuiltinScenario,
        request: ExperimentRequest,
        job_id: str | None,
    ) -> RunObservation:
        child_job_id = new_id()
        started_at = utc_now()
        request_model = self._execution_request(staging_dir, budget, cancel_window_ms)
        stop_bridge = threading.Event()
        timer_event = threading.Event()
        timer_stop = threading.Event()
        effective_cancel = threading.Event()

        def _bridge_cancellation() -> None:
            while not stop_bridge.is_set():
                if external_event.is_set() or timer_event.is_set() or self._kill_switch.is_active():
                    effective_cancel.set()
                    return
                stop_bridge.wait(0.02)

        bridge_thread = threading.Thread(
            target=_bridge_cancellation,
            name="bioseclab-chaos-cancel-bridge",
            daemon=True,
        )
        bridge_thread.start()

        def _timer() -> None:
            if cancel_after_seconds is not None and not timer_stop.wait(
                max(0.0, cancel_after_seconds)
            ):
                timer_event.set()

        timer_thread: threading.Thread | None = None
        if cancel_after_seconds is not None:
            timer_thread = threading.Thread(
                target=_timer,
                name="bioseclab-chaos-scenario-timer",
                daemon=True,
            )
            timer_thread.start()
        try:
            result: ExecutionResult = self._backend.run(
                request_model, cancellation_event=effective_cancel
            )
        finally:
            timer_stop.set()
            stop_bridge.set()
            bridge_thread.join(timeout=1.0)
            if timer_thread is not None:
                timer_thread.join(timeout=1.0)

        stdout = self._redactor.redact_text(result.stdout)
        stderr = self._redactor.redact_text(result.stderr)
        completed_at = max(utc_now(), started_at)
        outputs: list[ExecutionOutput] = list(result.outputs)
        metrics = _parse_metrics(stdout)
        observation = RunObservation(
            phase=phase,
            job_id=child_job_id,
            backend=result.backend,
            isolation_level=result.isolation_level,
            isolation_warning=result.isolation_warning,
            exit_code=result.exit_code,
            timed_out=result.timed_out,
            cancelled=result.cancelled,
            duration_seconds=result.duration_seconds,
            stdout=stdout,
            stderr=stderr,
            stdout_truncated=result.stdout_truncated,
            stderr_truncated=result.stderr_truncated,
            log_sha256=_log_digest(stdout, stderr),
            outputs=outputs,
            metrics=metrics,
            error_code=_parse_error_code(stderr),
            resource_usage=ResourceUsage(
                timeout_seconds=budget.timeout_seconds,
                cpu_count=budget.cpu_count,
                memory_mb=budget.memory_mb,
                pids_limit=budget.pids_limit,
                max_output_bytes=budget.max_output_bytes,
                duration_seconds=result.duration_seconds,
                stdout_bytes=len(stdout.encode("utf-8")),
                stderr_bytes=len(stderr.encode("utf-8")),
                output_count=len(outputs),
                output_total_bytes=sum(item.size_bytes for item in outputs),
                timed_out=result.timed_out,
                cancelled=result.cancelled,
            ),
            cleanup_ok=result.cleanup_ok,
        )
        self._persist_child_job(
            observation=observation,
            scenario=scenario,
            request=request,
            budget=budget,
            started_at=started_at,
            completed_at=completed_at,
            parent_job_id=job_id,
        )
        return observation

    def _persist_child_job(
        self,
        *,
        observation: RunObservation,
        scenario: BuiltinScenario,
        request: ExperimentRequest,
        budget: ResourceBudget,
        started_at: datetime,
        completed_at: datetime,
        parent_job_id: str | None,
    ) -> None:
        result = _json_dict(observation.model_dump(mode="json"))
        child = Job(
            job_id=observation.job_id,
            job_type=CHAOS_CHILD_JOB_TYPE,
            state=JobState.SUCCEEDED,
            progress=100.0,
            parameters=_json_dict(
                {
                    "synthetic": True,
                    "phase": observation.phase,
                    "scenario_id": scenario.definition.scenario_id,
                    "scenario_version": scenario.definition.scenario_version,
                    "seed": request.seed,
                    "target_id": request.target_id,
                    "parent_job_id": parent_job_id,
                }
            ),
            resource_budget=budget,
            created_at=started_at,
            started_at=started_at,
            finished_at=max(completed_at, started_at),
            updated_at=max(completed_at, started_at),
            result=result,
        )
        with session_scope(self._session_factory) as session:
            JobRepository(session).add(child)

    def _persist_incomplete_experiment(
        self,
        *,
        experiment_id: str,
        scenario: ScenarioDefinition,
        request: ExperimentRequest,
        created_at: datetime,
        result_state: ResultState,
        baseline_job_id: str | None,
        faulted_job_id: str | None,
        stage: str,
        reason: str,
        cleanup_ok: bool,
        actor: str,
    ) -> None:
        completed_at = max(utc_now(), created_at)
        differences = _json_dict(
            {
                "synthetic": True,
                "seed": request.seed,
                "scenario_id": scenario.scenario_id,
                "scenario_version": scenario.scenario_version,
                "interrupted": True,
                "stage": stage,
                "reason": reason,
                "cleanup_ok": cleanup_ok,
            }
        )
        cleanup_outcome = (
            "cleaned: interrupted experiment disposable directories removed"
            if cleanup_ok
            else "cleanup_incomplete: interrupted experiment directories could not be fully removed"
        )
        experiment = Experiment(
            experiment_id=experiment_id,
            scenario_id=scenario.scenario_id,
            scenario_version=scenario.scenario_version,
            seed=request.seed,
            target_description="LabRange labrange-python-demo synthetic experiment (interrupted)",
            baseline_job_id=baseline_job_id,
            faulted_job_id=faulted_job_id,
            resource_budget=self._budget,
            result_state=result_state,
            differences=differences,
            cleanup_outcome=cleanup_outcome,
            created_at=created_at,
            completed_at=completed_at,
        )
        with session_scope(self._session_factory) as session:
            ExperimentRepository(session).add(experiment)
        self._audit.record(
            action=AuditAction.CHAOS_EXPERIMENT,
            actor=actor,
            entity_type="experiment",
            entity_id=experiment_id,
            details={
                "synthetic": True,
                "scenario_id": scenario.scenario_id,
                "scenario_version": scenario.scenario_version,
                "seed": request.seed,
                "result_state": result_state.value,
                "stage": stage,
                "reason": reason,
                "cleanup_ok": cleanup_ok,
                "interrupted": True,
            },
            occurred_at=completed_at,
        )
