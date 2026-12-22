from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from bioseclab.cli import app as cli_app
from bioseclab.config import Settings
from bioseclab.doctor import DoctorReport, run_doctor
from bioseclab.persistence.migrations import run_migrations


def _settings(tmp_path: Path, **updates: object) -> Settings:
    base = Settings(
        _env_file=None,
        environment="test",
        database_url=f"sqlite:///{tmp_path / 'bioseclab.sqlite3'}",
        data_dir=tmp_path / "data",
        frontend_dist_dir=tmp_path / "frontend-dist",
        execution_allowed_executables="",
    )
    return base.model_copy(update=updates)


def _by_id(report: DoctorReport, check_id: str):
    matches = [check for check in report.checks if check.check_id == check_id]
    assert len(matches) == 1
    return matches[0]


def test_doctor_reports_clean_local_environment(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    settings.ensure_data_dir()
    run_migrations(settings.database_url)
    frontend = tmp_path / "frontend-dist"
    frontend.mkdir()
    (frontend / "index.html").write_text("<!doctype html><title>BioSecLab</title>", "utf-8")

    report = run_doctor(settings)
    assert report.ok
    assert report.status in {"ok", "warning"}
    assert report.bioseclab_version
    assert report.api_version == "v1"
    assert len(report.checks) == 8
    assert _by_id(report, "data_directory").status == "ok"
    database = _by_id(report, "database")
    assert database.status == "ok"
    assert "schema revision" in database.detail
    assert _by_id(report, "frontend").status == "ok"
    assert _by_id(report, "execution_mode").status == "ok"
    assert _by_id(report, "api_port").status in {"ok", "warning"}
    assert _by_id(report, "openssl").status in {"ok", "warning"}
    assert _by_id(report, "signing").status == "ok"
    assert _by_id(report, "external_tools").status in {"ok", "warning"}

    payload = report.as_dict()
    assert payload["ok"] is True
    assert payload["checks"][0]["check_id"] == "data_directory"


def test_doctor_warns_when_database_is_not_created_yet(tmp_path: Path) -> None:
    report = run_doctor(_settings(tmp_path))
    database = _by_id(report, "database")
    assert database.status == "warning"
    assert database.hint is not None and "db upgrade" in database.hint
    assert not (tmp_path / "bioseclab.sqlite3").exists()


def test_doctor_fails_when_data_directory_is_not_writable(tmp_path: Path) -> None:
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("file", "utf-8")
    report = run_doctor(_settings(tmp_path, data_dir=blocker))
    check = _by_id(report, "data_directory")
    assert check.status == "fail"
    assert report.status == "fail"
    assert not report.ok


def test_doctor_detects_outdated_database_schema(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    settings.ensure_data_dir()
    run_migrations(settings.database_url)
    connection = sqlite3.connect(tmp_path / "bioseclab.sqlite3")
    try:
        connection.execute("UPDATE alembic_version SET version_num = '0002_finding_category'")
        connection.commit()
    finally:
        connection.close()

    report = run_doctor(settings)
    database = _by_id(report, "database")
    assert database.status == "fail"
    assert "0002_finding_category" in database.detail
    assert database.hint is not None and "db upgrade" in database.hint


def test_doctor_detects_missing_allow_listed_executable(tmp_path: Path) -> None:
    settings = _settings(
        tmp_path, execution_allowed_executables="bioseclab-tool-that-does-not-exist"
    )
    report = run_doctor(settings)
    check = _by_id(report, "execution_mode")
    assert check.status == "fail"
    assert "bioseclab-tool-that-does-not-exist" in check.detail


def test_doctor_reports_allow_listed_tools_by_path(tmp_path: Path) -> None:
    tool = tmp_path / ("seqkit.exe" if os.name == "nt" else "seqkit")
    tool.write_bytes(b"placeholder")
    report = run_doctor(_settings(tmp_path, execution_allowed_executables=str(tool)))
    check = _by_id(report, "external_tools")
    assert check.status in {"ok", "warning"}
    found_part = check.detail.split("found:", 1)[1] if "found:" in check.detail else check.detail
    assert "seqkit" in found_part


def test_doctor_warns_when_frontend_is_not_built(tmp_path: Path) -> None:
    report = run_doctor(_settings(tmp_path))
    check = _by_id(report, "frontend")
    assert check.status == "warning"
    assert check.hint is not None and "bun run build" in check.hint


def test_doctor_warns_when_only_one_signing_path_is_set(tmp_path: Path) -> None:
    certificate = tmp_path / "signer-cert.pem"
    certificate.write_text("placeholder", "utf-8")
    report = run_doctor(_settings(tmp_path, gate_signing_certificate_path=certificate))
    assert _by_id(report, "signing").status == "warning"


def test_doctor_cli_reports_json_and_human_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BIOSECLAB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("BIOSECLAB_DATABASE_URL", f"sqlite:///{tmp_path / 'cli.sqlite3'}")
    monkeypatch.setenv("BIOSECLAB_FRONTEND_DIST_DIR", str(tmp_path / "frontend-dist"))
    runner = CliRunner()

    json_result = runner.invoke(cli_app, ["doctor", "--json"])
    assert json_result.exit_code == 0, json_result.output
    payload = json.loads(json_result.stdout)
    assert payload["ok"] is True
    ids = [check["check_id"] for check in payload["checks"]]
    assert "database" in ids and "frontend" in ids

    human_result = runner.invoke(cli_app, ["doctor"])
    assert human_result.exit_code == 0, human_result.output
    assert "Data directory:" in human_result.stdout
    assert "Overall:" in human_result.stdout

    blocker = tmp_path / "blocked-data"
    blocker.write_text("file", "utf-8")
    monkeypatch.setenv("BIOSECLAB_DATA_DIR", str(blocker))
    failed = runner.invoke(cli_app, ["doctor", "--json"])
    assert failed.exit_code == 1
    assert json.loads(failed.stdout)["ok"] is False
