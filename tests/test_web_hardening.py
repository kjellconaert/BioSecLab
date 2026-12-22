"""Tests for HTTP security headers, API cache policy, and offline-only docs."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from bioseclab.api import create_app
from bioseclab.config import Settings


def test_api_responses_have_security_headers_and_no_store(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/v1/health")
        assert response.status_code == 200
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert "camera=()" in response.headers["permissions-policy"]
        assert response.headers["cache-control"] == "no-store"
        assert "content-security-policy" not in response.headers


def test_error_responses_keep_security_headers(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        missing = client.get("/api/v1/artifacts/does-not-exist")
        assert missing.status_code == 404
        assert missing.headers["x-content-type-options"] == "nosniff"
        assert missing.headers["cache-control"] == "no-store"

        invalid = client.post("/api/v1/system/select-path", json={"kind": "other"})
        assert invalid.status_code == 422
        assert invalid.headers["x-content-type-options"] == "nosniff"


def test_frontend_responses_use_strict_content_security_policy(
    settings: Settings, tmp_path: Path
) -> None:
    frontend = tmp_path / "frontend-dist"
    frontend.mkdir()
    (frontend / "index.html").write_text(
        '<!doctype html><title>BioSecLab</title><script src="/theme-init.js"></script>',
        encoding="utf-8",
    )
    (frontend / "theme-init.js").write_text("// theme bootstrap\n", encoding="utf-8")
    app_settings = settings.model_copy(update={"frontend_dist_dir": frontend})

    with TestClient(create_app(app_settings)) as client:
        index = client.get("/")
        assert index.status_code == 200
        csp = index.headers["content-security-policy"]
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "script-src 'self' 'unsafe-inline'" not in csp
        assert "object-src 'none'" in csp
        assert "frame-ancestors 'none'" in csp
        assert index.headers["x-content-type-options"] == "nosniff"
        assert "no-store" not in index.headers.get("cache-control", "")

        script = client.get("/theme-init.js")
        assert script.status_code == 200


def test_interactive_api_docs_are_disabled_for_offline_use(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/docs").status_code == 404
        assert client.get("/docs").status_code == 404
        assert client.get("/redoc").status_code == 404
        openapi = client.get("/api/v1/openapi.json")
        assert openapi.status_code == 200
        assert openapi.headers["cache-control"] == "no-store"
