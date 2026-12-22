from __future__ import annotations

import json
import time
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from bioseclab.api.app import create_app
from bioseclab.cli import app as cli_app
from bioseclab.config import Settings
from bioseclab.domain import ResultState

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "sentinel"


def test_api_intake_analysis_report_and_html_headers(settings: Settings) -> None:
    app = create_app(settings)
    with TestClient(app) as client:
        intake_response = client.post(
            "/api/v1/artifacts",
            json={
                "path": str(FIXTURES / "valid.fastq"),
                "source": "api-test",
                "context": {"purpose": "synthetic"},
            },
        )
        assert intake_response.status_code == 200, intake_response.text
        artifact = intake_response.json()
        assert len(artifact["sha256"]) == 64
        assert artifact["original_filename"] == "valid.fastq"
        assert artifact["storage_namespace"] == "quarantine"
        assert artifact["metadata"]["source"] == "api-test"

        analysis_response = client.post(
            f"/api/v1/artifacts/{artifact['artifact_id']}/analyses",
            json={"actor": "api-test"},
        )
        assert analysis_response.status_code == 200, analysis_response.text
        job = analysis_response.json()
        job_id = job["job_id"]
        final = None
        for _ in range(100):
            job_response = client.get(f"/api/v1/jobs/{job_id}")
            assert job_response.status_code == 200
            final = job_response.json()
            if final["state"] in ("SUCCEEDED", "FAILED", "CANCELLED", "TIMED_OUT"):
                break
            time.sleep(0.05)
        assert final is not None
        assert final["state"] == "SUCCEEDED", final
        analysis_run_id = final["result"]["analysis_run_id"]
        assert final["result"]["result_state"] == "WARNING"

        run_response = client.get(f"/api/v1/analyses/{analysis_run_id}")
        assert run_response.status_code == 200
        run = run_response.json()
        assert run["result_state"] == "WARNING"
        assert run["evidence_refs"]

        report_response = client.get(f"/api/v1/analyses/{analysis_run_id}/report")
        assert report_response.status_code == 200
        report = report_response.json()
        assert report["schema_version"] == "1.0"
        assert report["report_type"] == "sentinel"
        assert report["detected_format"] == "FASTQ"
        assert report["result_state"] == "WARNING"
        assert report["artifact_sha256"] == artifact["sha256"]
        assert report["safety_notice"]
        assert report["limitations"]
        assert report["parser_comparison"]["observations"][0]["record_count"] == 2
        assert report["findings"]
        for finding in report["findings"]:
            assert {
                "code",
                "category",
                "severity",
                "status",
                "message",
                "artifact_sha256",
                "evidence_refs",
            } <= set(finding)
            assert finding["artifact_sha256"] == artifact["sha256"]
            assert finding["evidence_refs"]
        assert str(settings.data_dir) not in json.dumps(report)

        html_response = client.get(f"/api/v1/analyses/{analysis_run_id}/report.html")
        assert html_response.status_code == 200
        assert "default-src 'none'" in html_response.headers["content-security-policy"]
        assert html_response.headers["x-content-type-options"] == "nosniff"
        html = html_response.text
        assert "BioSecLab" in html
        assert "FASTQ" in html
        assert "No result proves a file is safe" in html
        assert "<script" not in html.lower()
        assert str(settings.data_dir) not in html

        missing_artifact = client.get("/api/v1/artifacts/artifact-does-not-exist")
        assert missing_artifact.status_code == 404
        missing_analysis = client.post(
            "/api/v1/artifacts/artifact-does-not-exist/analyses", json={}
        )
        assert missing_analysis.status_code == 404
        bad_source = client.post(
            "/api/v1/artifacts", json={"path": str(FIXTURES / "does-not-exist.fastq")}
        )
        assert bad_source.status_code == 400
        assert bad_source.json()["error"]["code"]


def test_api_size_limit_returns_413(settings: Settings) -> None:
    limited = settings.model_copy(update={"intake_max_bytes": 8})
    app = create_app(limited)
    with TestClient(app) as client:
        response = client.post("/api/v1/artifacts", json={"path": str(FIXTURES / "valid.fastq")})
        assert response.status_code == 413
        payload = response.json()
        assert payload["error"]["code"] == "FILE_TOO_LARGE"


def test_cli_ingest_and_analyze_write_reports(
    tmp_path: Path,
    monkeypatch,
) -> None:
    database_path = tmp_path / "cli.sqlite3"
    data_dir = tmp_path / "cli-data"
    monkeypatch.setenv("BIOSECLAB_DATABASE_URL", f"sqlite:///{database_path}")
    monkeypatch.setenv("BIOSECLAB_DATA_DIR", str(data_dir))
    monkeypatch.setenv("BIOSECLAB_FRONTEND_DIST_DIR", str(tmp_path / "no-frontend"))
    monkeypatch.setenv("BIOSECLAB_EXECUTION_ALLOWED_EXECUTABLES", "")
    monkeypatch.setenv("BIOSECLAB_AUTO_MIGRATE", "true")
    runner = CliRunner()

    ingest = runner.invoke(
        cli_app,
        [
            "artifact",
            "ingest",
            str(FIXTURES / "valid.vcf"),
            "--source",
            "cli-test",
            "--context",
            "purpose=synthetic",
        ],
    )
    assert ingest.exit_code == 0, ingest.output
    artifact = json.loads(ingest.stdout)
    assert artifact["original_filename"] == "valid.vcf"
    assert artifact["metadata"]["source"] == "cli-test"

    report_json = tmp_path / "report.json"
    report_html = tmp_path / "report.html"
    analyze = runner.invoke(
        cli_app,
        [
            "sentinel",
            "analyze",
            artifact["artifact_id"],
            "--report-json",
            str(report_json),
            "--report-html",
            str(report_html),
        ],
    )
    assert analyze.exit_code == 0, analyze.output
    report = json.loads(analyze.stdout)
    assert report["detected_format"] == "VCF"
    assert report["result_state"] == ResultState.WARNING.value
    saved = json.loads(report_json.read_text(encoding="utf-8"))
    assert saved["analysis_run_id"] == report["analysis_run_id"]
    assert saved["findings"] == report["findings"]
    html = report_html.read_text(encoding="utf-8")
    assert "VCF" in html
    assert "No result proves a file is safe" in html
    assert str(FIXTURES / "valid.vcf") not in json.dumps(saved)
    assert str(data_dir) not in json.dumps(saved)
    assert str(data_dir) not in html

    failing = runner.invoke(cli_app, ["artifact", "ingest", str(FIXTURES / "missing-file.fastq")])
    assert failing.exit_code != 0
    assert "INTAKE_SOURCE_INVALID" in failing.output
