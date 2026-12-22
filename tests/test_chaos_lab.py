from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.orm import Session, sessionmaker
from typer.testing import CliRunner

from bioseclab.api import create_app
from bioseclab.cli import app as cli_app
from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.jobs import JobCancelled
from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import ResultState
from bioseclab.modules.chaos_lab import (
    CHAOS_DEFAULT_SEED,
    CHAOS_EXPERIMENT_JOB_TYPE,
    CHAOS_PLUGIN_VERSION,
    ChaosKillSwitchActiveError,
    ChaosLabService,
    ChaosScenarioNotFoundError,
    ExperimentRequest,
)
from bioseclab.modules.labrange import LabRangeService
from bioseclab.persistence.database import session_scope
from bioseclab.persistence.repositories import JobRepository

FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "labrange"
SCENARIO_EXPECTATIONS: dict[str, tuple[str, str | None]] = {
    "missing-input": ("nonzero", "MISSING_INPUT"),
    "truncated-input-copy": ("nonzero", "FASTQ_INCOMPLETE"),
    "altered-non-sensitive-metadata": ("zero", None),
    "unavailable-test-reference": ("nonzero", "MISSING_REFERENCE"),
    "corrupted-intermediate-copy": ("nonzero", "INTERMEDIATE_MISMATCH"),
    "tool-unavailable": ("nonzero", "TOOL_UNAVAILABLE"),
    "bounded-resource-restriction": ("nonzero", "RESOURCE_LIMIT_INSUFFICIENT"),
    "cancel-interrupted-run": ("cancelled", None),
}


def _digest_tree(root: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            relative = path.relative_to(root).as_posix()
            digests[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digests


def _chaos_service(
    settings: Settings,
    session_factory: sessionmaker[Session],
    audit_service: AuditService,
    redactor: SecretRedactor,
) -> ChaosLabService:
    return ChaosLabService(
        session_factory,
        audit=audit_service,
        settings=settings,
        labrange=LabRangeService(FIXTURES),
        redactor=redactor,
    )


def _wait_for_terminal_job(
    client: TestClient, job_id: str, timeout: float = 15.0
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = client.get(f"/api/v1/jobs/{job_id}")
        assert response.status_code == 200
        job = response.json()
        if job["state"] in {"SUCCEEDED", "FAILED", "CANCELLED"}:
            return job
        time.sleep(0.02)
    raise AssertionError("Chaos experiment job did not finish in time")


def _isolated_cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_dir = tmp_path / "cli-data"
    monkeypatch.setenv("BIOSECLAB_DATA_DIR", str(data_dir))
    monkeypatch.setenv("BIOSECLAB_DATABASE_URL", f"sqlite:///{data_dir / 'bioseclab.sqlite3'}")
    monkeypatch.setenv("BIOSECLAB_LABRANGE_FIXTURE_DIR", str(FIXTURES))


def test_builtin_scenario_plugins_are_versioned_safe_and_complete(
    settings: Settings,
    session_factory: sessionmaker[Session],
    audit_service: AuditService,
    redactor: SecretRedactor,
) -> None:
    service = _chaos_service(settings, session_factory, audit_service, redactor)
    scenarios = service.list_scenarios()
    assert {item.scenario_id for item in scenarios} == set(SCENARIO_EXPECTATIONS)
    for scenario in scenarios:
        assert scenario.scenario_version == CHAOS_PLUGIN_VERSION
        assert scenario.plugin_id == f"bioseclab.chaos.{scenario.scenario_id}"
        assert scenario.synthetic_only is True
        assert scenario.network_required is False
        assert scenario.deterministic_seed_required is True
        assert scenario.safety_classification == "operational_data_integrity"
        assert scenario.target_selectors == ["labrange-python-demo"]
        assert scenario.preconditions
        assert scenario.cleanup_procedure
        assert scenario.allowed_scope
        assert scenario.mutation.description
        assert scenario.resource_budget.timeout_seconds == 10.0
        assert scenario.resource_budget.memory_mb == 128
        assert scenario.resource_budget.cpu_count == 1.0


def test_all_builtin_scenarios_meet_expectations_and_preserve_originals(
    settings: Settings,
    session_factory: sessionmaker[Session],
    audit_service: AuditService,
    redactor: SecretRedactor,
) -> None:
    service = _chaos_service(settings, session_factory, audit_service, redactor)
    original_digests = _digest_tree(FIXTURES)

    for scenario_id, (expected_exit, expected_error) in SCENARIO_EXPECTATIONS.items():
        report = service.run_experiment(scenario_id, seed=CHAOS_DEFAULT_SEED)
        assert report.result_state == ResultState.PASS, scenario_id
        assert report.experiment.scenario_id == scenario_id
        assert report.experiment.scenario_version == CHAOS_PLUGIN_VERSION
        assert report.experiment.seed == CHAOS_DEFAULT_SEED
        assert report.scenario.synthetic_only is True
        assert report.target.target_id == "labrange-python-demo"
        assert report.target.synthetic is True
        assert report.environment.synthetic is True
        assert report.environment.network_policy
        assert report.declared_limits.timeout_seconds == 10.0
        assert report.declared_limits.memory_mb == 128
        assert report.declared_limits.cpu_count == 1.0
        assert report.limitations

        baseline = report.baseline
        faulted = report.faulted
        recovery = report.recovery
        assert baseline.exit_code == 0
        assert baseline.synthetic is True
        assert baseline.cleanup_ok is True
        assert baseline.metrics is not None
        assert baseline.metrics["read_count"] == 24
        assert baseline.metrics["sample_count"] == 6
        assert baseline.metrics["panel"] == "SYNTHETIC-PANEL-A"
        assert sorted(item.path for item in baseline.outputs) == [
            "metrics.tsv",
            "summary.json",
        ]
        assert faulted.phase == "faulted"
        assert recovery.phase == "recovery"
        assert recovery.exit_code == 0
        assert recovery.metrics == baseline.metrics
        assert {item.path: item.sha256 for item in recovery.outputs} == {
            item.path: item.sha256 for item in baseline.outputs
        }
        assert recovery.log_sha256 == baseline.log_sha256
        assert faulted.cleanup_ok is True
        assert recovery.cleanup_ok is True

        differences = report.experiment.differences
        assert differences["seed"] == CHAOS_DEFAULT_SEED
        assert differences["scenario_version"] == CHAOS_PLUGIN_VERSION
        assert differences["expected_observation_met"] is True
        assert isinstance(differences["evidence_id"], str)
        assert differences["originals_unchanged"] is True
        assert differences["recovery"]["matches_baseline_outputs"] is True
        assert differences["recovery"]["matches_baseline_metrics"] is True
        assert differences["recovery"]["matches_baseline_logs"] is True
        assert differences["cleanup"]["experiment_workspace_removed"] is True
        assert differences["cleanup"]["cleanup_ok"] is True
        assert report.originals_unchanged is True
        assert report.cleanup_outcome.startswith("cleaned:")

        if expected_exit == "zero":
            assert faulted.exit_code == 0
            assert faulted.cancelled is False
            assert faulted.outputs
            assert differences["output_hashes"]["changed"] is True
            assert differences["logs"]["changed"] is True
            assert "panel" in differences["metrics"]["changed_keys"]
            assert faulted.metrics is not None
            assert faulted.metrics["panel"] != baseline.metrics["panel"]
            fault_marker = differences["fault_application"]
            assert fault_marker["seed"] == CHAOS_DEFAULT_SEED
        elif expected_exit == "cancelled":
            assert faulted.cancelled is True
            assert faulted.timed_out is False
            assert faulted.error_code is None
            assert faulted.outputs == []
            assert differences["cancelled"]["changed"] is True
        else:
            assert faulted.exit_code not in (None, 0)
            assert faulted.cancelled is False
            assert faulted.timed_out is False
            assert faulted.outputs == []
            assert faulted.error_code == expected_error
            assert differences["error_codes"]["faulted"] == expected_error
            assert differences["exit_status"]["changed"] is True
            assert differences["output_hashes"]["changed"] is True

        if scenario_id == "bounded-resource-restriction":
            assert report.faulted_limits.memory_mb == 32
            assert report.faulted_limits.cpu_count == 0.5
            assert faulted.resource_usage.memory_mb == 32
            assert faulted.resource_usage.cpu_count == 0.5
            assert report.declared_limits.memory_mb == 128
            assert differences["resource_usage"]["limits_changed"] is True

        stored = service.get_report(report.experiment.experiment_id)
        assert stored.experiment.experiment_id == report.experiment.experiment_id
        assert stored.result_state == ResultState.PASS
        assert stored.faulted.error_code == report.faulted.error_code
        assert stored.cleanup_outcome == report.cleanup_outcome

        with session_scope(session_factory) as session:
            repo = JobRepository(session)
            assert repo.get(report.experiment.baseline_job_id or "") is not None
            assert repo.get(report.experiment.faulted_job_id or "") is not None
            assert repo.get(report.recovery.job_id) is not None
            assert repo.get(report.recovery.job_id).job_type == "chaos.pipeline_run"

        workspace_root = settings.chaos_workspace_dir
        if workspace_root.exists():
            assert list(workspace_root.iterdir()) == []
        assert _digest_tree(FIXTURES) == original_digests


def test_fixed_seed_produces_repeatable_comparison_results(
    settings: Settings,
    session_factory: sessionmaker[Session],
    audit_service: AuditService,
    redactor: SecretRedactor,
) -> None:
    service = _chaos_service(settings, session_factory, audit_service, redactor)
    first = service.run_experiment("altered-non-sensitive-metadata", seed=CHAOS_DEFAULT_SEED)
    second = service.run_experiment("altered-non-sensitive-metadata", seed=CHAOS_DEFAULT_SEED)

    first_diff = dict(first.experiment.differences)
    second_diff = dict(second.experiment.differences)
    first_diff.pop("evidence_id")
    second_diff.pop("evidence_id")
    assert first_diff == second_diff
    assert first_diff["output_hashes"]["baseline"] == second_diff["output_hashes"]["baseline"]
    assert first_diff["logs"]["faulted_sha256"] == second_diff["logs"]["faulted_sha256"]
    assert first.baseline.metrics == second.baseline.metrics
    assert first.faulted.metrics == second.faulted.metrics
    assert first.experiment.experiment_id != second.experiment.experiment_id


def test_invalid_request_target_mode_and_unknown_scenario_are_rejected(
    settings: Settings,
    session_factory: sessionmaker[Session],
    audit_service: AuditService,
    redactor: SecretRedactor,
) -> None:
    with pytest.raises(ValidationError):
        ExperimentRequest(scenario_id="missing-input", seed=-1)
    with pytest.raises(ValidationError):
        ExperimentRequest(scenario_id="missing-input", seed=1, target_id="real-dataset")
    with pytest.raises(ValidationError):
        ExperimentRequest(scenario_id="missing-input", seed=1, mode="production")
    service = _chaos_service(settings, session_factory, audit_service, redactor)
    with pytest.raises(ChaosScenarioNotFoundError):
        service.run_experiment("not-a-scenario")
    with pytest.raises(ValidationError):
        service.run_experiment("missing-input", target_id="real-dataset")


def test_kill_switch_fails_closed_blocks_runs_and_resets(
    settings: Settings,
    session_factory: sessionmaker[Session],
    audit_service: AuditService,
    redactor: SecretRedactor,
) -> None:
    service = _chaos_service(settings, session_factory, audit_service, redactor)
    switch_path = settings.effective_chaos_kill_switch_file
    assert service.kill_switch_state().active is False

    active = service.activate_kill_switch("Synthetic emergency stop")
    assert active.active is True
    assert active.file_backed is True
    assert active.fail_closed is True
    assert active.reason == "Synthetic emergency stop"
    assert switch_path.is_file()
    with pytest.raises(ChaosKillSwitchActiveError):
        service.run_experiment("missing-input")
    assert service.list_experiments() == []

    malformed = service.reset_kill_switch()
    assert malformed.active is False
    switch_path.write_text("{not valid json", encoding="utf-8")
    failed_closed = service.kill_switch_state()
    assert failed_closed.active is True
    assert failed_closed.reason is not None
    assert "malformed" in failed_closed.reason
    with pytest.raises(ChaosKillSwitchActiveError):
        service.run_experiment("missing-input")

    switch_path.unlink()
    target = switch_path.parent / "kill-target.json"
    target.write_text(json.dumps({"active": False}), encoding="utf-8")
    from support import make_symlink_or_skip

    make_symlink_or_skip(target, switch_path)
    symlink_state = service.kill_switch_state()
    assert symlink_state.active is True
    assert symlink_state.reason is not None
    assert "not a regular file" in symlink_state.reason
    assert service.reset_kill_switch().active is False
    report = service.run_experiment("missing-input", seed=CHAOS_DEFAULT_SEED)
    assert report.result_state == ResultState.PASS


def test_external_cancellation_cleans_up_and_records_incomplete_experiment(
    settings: Settings,
    session_factory: sessionmaker[Session],
    audit_service: AuditService,
    redactor: SecretRedactor,
) -> None:
    service = _chaos_service(settings, session_factory, audit_service, redactor)
    original_digests = _digest_tree(FIXTURES)
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(JobCancelled):
        service.run_experiment("missing-input", cancellation_event=cancel)
    experiments = service.list_experiments()
    assert len(experiments) == 1
    incomplete = experiments[0]
    assert incomplete.result_state == ResultState.ERROR
    assert incomplete.cleanup_outcome.startswith("cleaned:")
    assert incomplete.differences["interrupted"] is True
    workspace_root = settings.chaos_workspace_dir
    if workspace_root.exists():
        assert list(workspace_root.iterdir()) == []
    assert _digest_tree(FIXTURES) == original_digests


def test_chaos_and_labrange_api_flow(settings: Settings) -> None:
    app = create_app(settings)
    with TestClient(app) as client:
        health = client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json()["plugins_loaded"] == 11

        scenarios = client.get("/api/v1/chaos/scenarios")
        assert scenarios.status_code == 200
        assert {item["scenario_id"] for item in scenarios.json()} == set(SCENARIO_EXPECTATIONS)

        catalogue = client.get("/api/v1/labrange/catalogue")
        assert catalogue.status_code == 200
        assert len(catalogue.json()["fixtures"]) == 25
        assert catalogue.json()["synthetic"] is True
        verification = client.get("/api/v1/labrange/verify")
        assert verification.status_code == 200
        assert verification.json()["valid"] is True

        submitted = client.post(
            "/api/v1/chaos/experiments",
            json={
                "scenario_id": "truncated-input-copy",
                "seed": CHAOS_DEFAULT_SEED,
                "target_id": "labrange-python-demo",
                "mode": "synthetic",
                "actor": "api-test",
            },
        )
        assert submitted.status_code == 200, submitted.text
        job = submitted.json()
        assert job["job_type"] == CHAOS_EXPERIMENT_JOB_TYPE
        finished = _wait_for_terminal_job(client, job["job_id"])
        assert finished["state"] == "SUCCEEDED", finished
        result = finished["result"]
        assert result["synthetic"] is True
        assert result["result_state"] == "PASS"
        assert result["originals_unchanged"] is True
        assert result["expected_observation_met"] is True
        experiment_id = result["experiment_id"]

        experiment = client.get(f"/api/v1/chaos/experiments/{experiment_id}")
        assert experiment.status_code == 200
        assert experiment.json()["result_state"] == "PASS"
        report = client.get(f"/api/v1/chaos/experiments/{experiment_id}/report")
        assert report.status_code == 200
        assert report.json()["faulted"]["error_code"] == "FASTQ_INCOMPLETE"
        listed = client.get("/api/v1/chaos/experiments")
        assert listed.status_code == 200
        assert [item["experiment_id"] for item in listed.json()] == [experiment_id]

        assert (
            client.post(
                "/api/v1/chaos/experiments",
                json={"scenario_id": "missing-input", "mode": "production"},
            ).status_code
            == 422
        )
        unknown = client.post("/api/v1/chaos/experiments", json={"scenario_id": "not-a-scenario"})
        assert unknown.status_code == 400
        assert unknown.json()["error"]["code"] == "CHAOS_SCENARIO_NOT_FOUND"

        activated = client.post("/api/v1/chaos/kill-switch", json={"reason": "API synthetic stop"})
        assert activated.status_code == 200
        assert activated.json()["active"] is True
        blocked = client.post("/api/v1/chaos/experiments", json={"scenario_id": "missing-input"})
        assert blocked.status_code == 409
        assert blocked.json()["error"]["code"] == "CHAOS_KILL_SWITCH_ACTIVE"
        state = client.get("/api/v1/chaos/kill-switch")
        assert state.json()["active"] is True
        reset = client.post("/api/v1/chaos/kill-switch/reset", json={})
        assert reset.status_code == 200
        assert reset.json()["active"] is False


def test_chaos_cli_commands_and_kill_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _isolated_cli_env(tmp_path, monkeypatch)
    runner = CliRunner()

    scenarios = runner.invoke(cli_app, ["chaos", "scenarios"])
    assert scenarios.exit_code == 0, scenarios.output
    assert len(json.loads(scenarios.stdout)) == 8

    report_path = tmp_path / "report.json"
    run = runner.invoke(
        cli_app,
        [
            "chaos",
            "run",
            "truncated-input-copy",
            "--seed",
            str(CHAOS_DEFAULT_SEED),
            "--report-json",
            str(report_path),
        ],
    )
    assert run.exit_code == 0, run.output
    report = json.loads(run.stdout)
    assert report["result_state"] == "PASS"
    assert json.loads(report_path.read_text(encoding="utf-8"))["result_state"] == "PASS"
    experiment_id = report["experiment"]["experiment_id"]

    listed = runner.invoke(cli_app, ["chaos", "list"])
    assert listed.exit_code == 0
    assert [item["experiment_id"] for item in json.loads(listed.stdout)] == [experiment_id]
    shown = runner.invoke(cli_app, ["chaos", "show", experiment_id])
    assert shown.exit_code == 0
    assert json.loads(shown.stdout)["result_state"] == "PASS"
    fetched = runner.invoke(cli_app, ["chaos", "report", experiment_id])
    assert fetched.exit_code == 0
    assert json.loads(fetched.stdout)["experiment"]["experiment_id"] == experiment_id

    invalid = runner.invoke(
        cli_app,
        ["chaos", "run", "missing-input", "--target-id", "real-dataset"],
    )
    assert invalid.exit_code == 2

    stop = runner.invoke(cli_app, ["chaos", "kill-switch", "--reason", "CLI synthetic stop"])
    assert stop.exit_code == 0
    assert json.loads(stop.stdout)["active"] is True
    blocked = runner.invoke(cli_app, ["chaos", "run", "missing-input"])
    assert blocked.exit_code == 1
    assert "CHAOS_KILL_SWITCH_ACTIVE" in blocked.stderr
    reset = runner.invoke(cli_app, ["chaos", "kill-switch-reset"])
    assert reset.exit_code == 0
    assert json.loads(reset.stdout)["active"] is False
