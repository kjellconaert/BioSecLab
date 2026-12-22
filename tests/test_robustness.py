"""Robustness checks for API error handling, desktop launch helpers, and Windows support."""

from __future__ import annotations

import os
import socket
from pathlib import Path, PureWindowsPath

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from typer.testing import CliRunner

from bioseclab import desktop
from bioseclab.api import create_app
from bioseclab.cli import app as cli_app
from bioseclab.config import Settings
from bioseclab.desktop import (
    build_app_window_command,
    find_available_port,
    prepare_desktop_settings,
)
from bioseclab.execution import podman as podman_module
from bioseclab.execution.errors import ExecutionBackendUnavailableError
from bioseclab.execution.local import build_local_environment
from bioseclab.execution.workspace import ExecutionWorkspace


def test_api_error_handlers_return_json_errors(settings: Settings) -> None:
    app = create_app(settings)
    with TestClient(app) as client:
        malformed = client.post(
            "/api/v1/artifacts",
            content="{not-json",
            headers={"Content-Type": "application/json"},
        )
        assert malformed.status_code == 400
        assert malformed.json()["error"]["code"] == "INVALID_JSON"
        assert "not valid JSON" in malformed.json()["error"]["message"]

        invalid = client.post("/api/v1/artifacts", json={"path": 123})
        assert invalid.status_code == 422
        body = invalid.json()
        assert body["error"]["code"] == "REQUEST_VALIDATION_FAILED"
        assert "path" in body["error"]["message"]
        assert "123" not in body["error"]["message"]

        missing = client.get("/api/v1/does-not-exist")
        assert missing.status_code == 404
        assert missing.json()["error"]["code"] == "NOT_FOUND"

        wrong_method = client.delete("/api/v1/health")
        assert wrong_method.status_code == 405
        assert wrong_method.json()["error"]["code"] == "METHOD_NOT_ALLOWED"
        assert "allow" in {key.lower() for key in wrong_method.headers}

        wrong_body = client.post(
            "/api/v1/artifacts",
            content="path=x",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert wrong_body.status_code == 422
        assert wrong_body.json()["error"]["code"] == "REQUEST_VALIDATION_FAILED"


def test_cli_launch_rejects_invalid_address_and_port() -> None:
    runner = CliRunner()
    non_loopback = runner.invoke(cli_app, ["launch", "--host", "0.0.0.0", "--no-browser"])
    assert non_loopback.exit_code == 2
    assert "loopback" in non_loopback.output

    bad_port = runner.invoke(cli_app, ["launch", "--port", "70000", "--no-browser"])
    assert bad_port.exit_code == 2
    assert "Port must be between 1 and 65535." in bad_port.output


def test_find_available_port_skips_busy_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        busy_port = int(listener.getsockname()[1])
        chosen = find_available_port("127.0.0.1", busy_port)
        assert chosen != busy_port
        assert 1 <= chosen <= 65535


def test_prepare_desktop_settings_uses_per_user_data_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name == "nt":
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
        expected_data_dir = tmp_path / "local" / "BioSecLab" / "data"
    else:
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
        expected_data_dir = tmp_path / "xdg" / "bioseclab"
    settings = Settings(_env_file=None)
    prepared = prepare_desktop_settings(settings, host="127.0.0.1", port=8765)
    assert prepared.data_dir == expected_data_dir
    assert (
        prepared.database_url == f"sqlite:///{(expected_data_dir / 'bioseclab.sqlite3').as_posix()}"
    )
    assert prepared.api_port == 8765

    explicit = Settings(
        _env_file=None,
        data_dir=tmp_path / "custom",
        database_url=f"sqlite:///{(tmp_path / 'custom' / 'custom.sqlite3').as_posix()}",
    )
    preserved = prepare_desktop_settings(explicit, port=9001)
    assert preserved.data_dir == tmp_path / "custom"
    assert preserved.database_url == explicit.database_url
    assert preserved.api_port == 9001


def test_local_environment_builds_platform_specific_minimal_env(tmp_path: Path) -> None:
    workspace = ExecutionWorkspace.create(tmp_path / "workspaces", [])
    try:
        posix = build_local_environment(workspace, Path("/usr/bin/samtools"), windows=False)
        assert posix["PATH"] == "/usr/local/bin:/usr/bin:/bin"
        assert posix["HOME"] == str(workspace.home_dir)

        windows_executable = PureWindowsPath(r"C:\Program Files\Tools\samtools.exe")
        windows = build_local_environment(workspace, windows_executable, windows=True)
        assert windows["HOME"] == str(workspace.home_dir)
        assert windows["USERPROFILE"] == str(workspace.home_dir)
        assert windows["TEMP"] == str(workspace.tmp_dir)
        assert windows["TMP"] == str(workspace.tmp_dir)
        assert r"C:\Program Files\Tools" in windows["PATH"]
    finally:
        assert workspace.cleanup() is True


def test_windows_executable_paths_are_accepted_and_shell_tokens_rejected() -> None:
    settings = Settings(
        _env_file=None,
        gate_signing_executable=r"C:\Program Files\OpenSSL\bin\openssl.exe",
        chaos_python_executable=r"C:\Program Files\Python313\python.exe",
    )
    assert settings.gate_signing_executable.endswith("openssl.exe")
    assert settings.chaos_python_executable is not None

    for bad_value in (
        "openssl; rm -rf /",
        "sh -c 'echo pwned'",
        r"..\evil\openssl.exe",
        "openssl && echo bad",
        "openssl\nwhoami",
    ):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, gate_signing_executable=bad_value)


def test_podman_backend_reports_windows_unsupported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(podman_module, "_IS_WINDOWS", True)
    with pytest.raises(ExecutionBackendUnavailableError) as exc_info:
        podman_module.PodmanBackend([])
    assert "Linux only" in exc_info.value.message


def test_app_window_command_uses_available_browser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_browser = tmp_path / "browser.exe"
    fake_browser.write_bytes(b"")
    monkeypatch.setattr(desktop, "_browser_candidates", lambda: [fake_browser])
    profile = tmp_path / "app-window"

    command = build_app_window_command("http://127.0.0.1:8765", profile)
    assert command is not None
    assert command[0] == str(fake_browser)
    assert "--app=http://127.0.0.1:8765" in command
    assert f"--user-data-dir={profile}" in command

    monkeypatch.setattr(desktop, "_browser_candidates", lambda: [])
    assert build_app_window_command("http://127.0.0.1:8765", profile) is None
