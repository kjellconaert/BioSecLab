from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from bioseclab.cli import app as cli_app
from bioseclab.config import Settings
from bioseclab.demo import DEMO_NOTICE, run_demo
from bioseclab.domain import PolicyOutcome, ResultState

FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "labrange"


def _digest_tree(root: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            relative = path.relative_to(root).as_posix()
            digests[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digests


def test_offline_synthetic_demo_exercises_all_modules_and_is_labelled(
    tmp_path: Path, settings: Settings
) -> None:
    original_digests = _digest_tree(FIXTURES)
    output_dir = tmp_path / "demo"
    report = run_demo(output_dir, base_settings=settings, actor="demo-test")

    assert report.synthetic is True
    assert report.report_type == "synthetic_demo"
    assert report.notice == DEMO_NOTICE
    assert "SYNTHETIC" in report.notice
    assert report.fixture_catalogue_valid is True
    assert report.fixture_catalogue_id == "labrange-synthetic-v1"
    assert report.fixture_catalogue_version == "1.0.0"
    assert report.artifact.metadata["context"]["synthetic"] is True
    reads_digest = hashlib.sha256((FIXTURES / "reads.fastq").read_bytes()).hexdigest()
    assert report.artifact.sha256 == reads_digest
    assert report.sentinel_report.result_state != ResultState.FAIL
    assert report.workflow_result_state == ResultState.WARNING
    assert report.workflow_evidence_ids
    assert report.workflow_missing_fields
    assert report.chaos_report.experiment.scenario_id == "truncated-input-copy"
    assert report.chaos_report.result_state == ResultState.PASS
    assert report.chaos_report.originals_unchanged is True
    assert report.chaos_report.synthetic is True
    assert report.gate_outcome in {PolicyOutcome.PASS, PolicyOutcome.WARNING}
    assert report.gate_evaluation.outcome == report.gate_outcome
    assert report.gate_evaluation.decision.decision_id == report.gate_decision_id
    assert report.limitations

    report_path = output_dir / report.report_file
    assert report_path.is_file()
    stored = json.loads(report_path.read_text(encoding="utf-8"))
    assert stored["synthetic"] is True
    assert stored["report_type"] == "synthetic_demo"
    assert stored["notice"] == DEMO_NOTICE
    assert stored["chaos_report"]["synthetic"] is True
    assert stored["chaos_report"]["result_state"] == "PASS"
    assert stored["sentinel_report"]["report_type"] == "sentinel"
    assert stored["workflow_evidence_ids"] == report.workflow_evidence_ids
    assert stored["gate_evaluation"]["outcome"] == report.gate_outcome.value
    assert _digest_tree(FIXTURES) == original_digests


def test_demo_is_repeatable_with_fixed_seed(tmp_path: Path, settings: Settings) -> None:
    first = run_demo(tmp_path / "first", base_settings=settings)
    second = run_demo(tmp_path / "second", base_settings=settings)
    assert first.artifact.sha256 == second.artifact.sha256
    assert first.sentinel_report.result_state == second.sentinel_report.result_state
    assert first.workflow_result_state == second.workflow_result_state
    assert first.workflow_missing_fields == second.workflow_missing_fields
    assert first.workflow_evidence_ids and second.workflow_evidence_ids
    assert first.gate_outcome == second.gate_outcome
    assert first.chaos_report.result_state == second.chaos_report.result_state == ResultState.PASS
    first_diff = dict(first.chaos_report.experiment.differences)
    second_diff = dict(second.chaos_report.experiment.differences)
    first_diff.pop("evidence_id")
    second_diff.pop("evidence_id")
    assert first_diff == second_diff


def test_demo_cli_writes_clearly_labelled_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / "cli-data"
    monkeypatch.setenv("BIOSECLAB_DATA_DIR", str(data_dir))
    monkeypatch.setenv("BIOSECLAB_DATABASE_URL", f"sqlite:///{data_dir / 'bioseclab.sqlite3'}")
    monkeypatch.setenv("BIOSECLAB_LABRANGE_FIXTURE_DIR", str(FIXTURES))
    output_dir = tmp_path / "cli-demo"
    runner = CliRunner()
    result = runner.invoke(cli_app, ["demo", "--output-dir", str(output_dir)])
    assert result.exit_code == 0, result.output
    summary = json.loads(result.stdout)
    assert summary["synthetic"] is True
    assert "SYNTHETIC" in summary["notice"]
    assert summary["chaos_result_state"] == "PASS"
    assert summary["sentinel_result_state"] in {"PASS", "WARNING"}
    assert summary["workflow_result_state"] == "WARNING"
    assert summary["gate_outcome"] in {"PASS", "WARNING"}
    report_path = Path(summary["report_path"])
    assert report_path == (output_dir.resolve() / "demo_report.json")
    assert report_path.is_file()
    assert json.loads(report_path.read_text(encoding="utf-8"))["synthetic"] is True
    assert os.access(report_path, os.R_OK)
