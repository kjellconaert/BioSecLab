from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from typer.testing import CliRunner

from bioseclab import API_VERSION, __version__
from bioseclab.api import create_app
from bioseclab.cli import app as cli_app
from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.domain import AuditAction
from bioseclab.errors import BioSecLabError

EXAMPLE_MANIFEST = Path(__file__).resolve().parents[1] / "docs" / "plugins" / "example-plugin.json"


def test_health_endpoint_and_openapi(settings: Settings) -> None:
    app = create_app(settings)
    with TestClient(app) as client:
        response = client.get(f"/api/{API_VERSION}/health")
        assert response.status_code == 200
        payload = response.json()
        assert payload["schema_version"] == "1.0"
        assert payload["status"] == "ok"
        assert payload["service"] == "BioSecLab"
        assert payload["version"] == __version__
        assert payload["api_version"] == API_VERSION
        assert payload["database"] == "ok"
        assert payload["execution_mode"] == "local"
        assert payload["plugins_loaded"] == 11
        assert payload["job_manager"] == {"running": True, "max_concurrency": 2}

        openapi = client.get("/api/v1/openapi.json")
        assert openapi.status_code == 200
        document = openapi.json()
        assert "/api/v1/health" in document["paths"]

        assert client.get("/").status_code == 404
    assert not app.state.job_manager.running


def test_settings_reject_non_loopback_host() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, api_host="0.0.0.0")
    with pytest.raises(ValidationError):
        Settings(_env_file=None, job_max_concurrency=0)


def test_local_plugin_discovery_is_audited_and_invalid_manifests_fail_startup(
    settings: Settings, tmp_path: Path
) -> None:
    plugin_dir = tmp_path / "plugins"
    plugin_dir.mkdir()
    shutil.copy(EXAMPLE_MANIFEST, plugin_dir / "example-plugin.json")
    valid_settings = settings.model_copy(update={"plugin_manifest_dir": plugin_dir})
    app = create_app(valid_settings)
    with TestClient(app) as client:
        payload = client.get("/api/v1/health").json()
        assert payload["plugins_loaded"] == 12
        audit = AuditService(app.state.session_factory)
        events = audit.list_events(limit=10)
        assert len(events) == 1
        assert events[0].action == AuditAction.PLUGIN_CHANGE
        assert events[0].details["plugin_id"] == "example-file-validator"

    bad_dir = tmp_path / "bad-plugins"
    bad_dir.mkdir()
    (bad_dir / "bad.json").write_text(json.dumps({"plugin_id": "bad", "version": "x"}))
    bad_settings = settings.model_copy(update={"plugin_manifest_dir": bad_dir})
    with (
        pytest.raises(BioSecLabError) as exc_info,
        TestClient(create_app(bad_settings)),
    ):
        pass
    assert exc_info.value.code == "PLUGIN_DISCOVERY_FAILED"


def test_cli_version() -> None:
    runner = CliRunner()
    result = runner.invoke(cli_app, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout
