from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from bioseclab.api import create_app
from bioseclab.cli import app as cli_app
from bioseclab.config import Settings
from support import resolve_openssl_or_skip

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "labrange"
READS = FIXTURES / "reads.fastq"
WORKFLOW_RUN = FIXTURES / "workflow_run"
READS_SHA256 = "67c2afad5a20696eb44aca01132d71c5fa885b971cae2d227742a90afdc469b8"


def _make_certificate(directory: Path) -> tuple[Path, Path]:
    executable = resolve_openssl_or_skip()
    directory.mkdir(parents=True, exist_ok=True)
    key_path = directory / "signer-key.pem"
    cert_path = directory / "signer-cert.pem"
    result = subprocess.run(
        [
            executable,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=BioSecLab End-to-End Test Signer",
        ],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    return cert_path, key_path


def _signing_material(tmp_path: Path) -> tuple[Path, Path, Path]:
    cert_path, key_path = _make_certificate(tmp_path / "signing")
    trust_dir = tmp_path / "trust"
    trust_dir.mkdir()
    shutil.copy(cert_path, trust_dir / "signer.pem")
    return cert_path, key_path, trust_dir


def _wait_for_job(client: TestClient, job_id: str, timeout: float = 30.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = client.get(f"/api/v1/jobs/{job_id}")
        assert response.status_code == 200, response.text
        job = response.json()
        if job["state"] in {"SUCCEEDED", "FAILED", "CANCELLED"}:
            return job
        time.sleep(0.02)
    raise AssertionError(f"Job {job_id} did not finish before timeout.")


def _modified_workflow_copy(tmp_path: Path) -> Path:
    target = tmp_path / "workflow_run_modified"
    shutil.copytree(WORKFLOW_RUN, target)
    metadata_path = target / "run-metadata.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["params"]["panel"] = "SYNTHETIC-PANEL-B"
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return target


def _cli_text(result: Any) -> str:
    output = getattr(result, "output", "")
    stderr = getattr(result, "stderr", "")
    return f"{output}\n{stderr}"


def test_end_to_end_api_flow(tmp_path: Path) -> None:
    cert_path, key_path, trust_dir = _signing_material(tmp_path)
    settings = Settings(
        _env_file=None,
        environment="test",
        database_url=f"sqlite:///{tmp_path / 'api-e2e.sqlite3'}",
        data_dir=tmp_path / "data",
        auto_migrate=True,
        frontend_dist_dir=tmp_path / "no-frontend",
        job_poll_interval_seconds=0.01,
        job_max_concurrency=1,
        execution_allowed_executables="",
        labrange_fixture_dir=FIXTURES,
        gate_signing_certificate_path=cert_path,
        gate_signing_private_key_path=key_path,
        gate_trust_dir=trust_dir,
    )
    app = create_app(settings)
    modified_workflow = _modified_workflow_copy(tmp_path)
    with TestClient(app) as client:
        health = client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        artifact_response = client.post(
            "/api/v1/artifacts",
            json={
                "path": str(READS),
                "source": "api-e2e",
                "context": {"synthetic": True, "api_key": "TOP_SECRET_VALUE"},
                "actor": "api-e2e-operator",
            },
        )
        assert artifact_response.status_code == 200, artifact_response.text
        assert "TOP_SECRET_VALUE" not in artifact_response.text
        artifact = artifact_response.json()
        artifact_id = artifact["artifact_id"]
        assert artifact["sha256"] == READS_SHA256
        assert client.get(f"/api/v1/artifacts/{artifact_id}").status_code == 200
        listed_artifacts = client.get("/api/v1/artifacts?limit=1&offset=0")
        assert listed_artifacts.status_code == 200
        assert len(listed_artifacts.json()) == 1
        assert client.get(f"/api/v1/artifacts/{artifact_id}/analyses").json() == []

        submitted = client.post(f"/api/v1/artifacts/{artifact_id}/analyses", json={})
        assert submitted.status_code == 200, submitted.text
        analysis_job = _wait_for_job(client, submitted.json()["job_id"])
        assert analysis_job["state"] == "SUCCEEDED", analysis_job
        analysis_run_id = analysis_job["result"]["analysis_run_id"]

        report_response = client.get(f"/api/v1/analyses/{analysis_run_id}/report")
        assert report_response.status_code == 200, report_response.text
        report = report_response.json()
        assert report["result_state"] == "WARNING"
        assert report["artifact_sha256"] == READS_SHA256
        assert report["parser_comparison"]["observations"]
        assert len(report["parser_comparison"]["observations"]) >= 2
        assert report["parser_comparison"]["limitations"]
        assert report["findings"]
        assert report["limitations"]
        assert report["safety_notice"]
        assert len(client.get(f"/api/v1/artifacts/{artifact_id}/analyses").json()) == 1
        analyses = client.get("/api/v1/analyses?limit=1&offset=0")
        assert analyses.status_code == 200
        assert analyses.json()[0]["analysis_run_id"] == analysis_run_id
        findings = client.get("/api/v1/findings?limit=1&offset=0")
        assert findings.status_code == 200
        assert len(findings.json()) == 1
        jobs = client.get("/api/v1/jobs?limit=1&offset=0")
        assert jobs.status_code == 200
        assert jobs.json()[0]["job_type"] == "sentinel.analysis"

        workflow_one = client.post(
            "/api/v1/workflows/import",
            json={
                "path": str(WORKFLOW_RUN),
                "platform": "nextflow",
                "actor": "api-e2e-operator",
                "context": {"synthetic": True, "api_key": "WF_SECRET_VALUE"},
            },
        )
        assert workflow_one.status_code == 200, workflow_one.text
        assert "WF_SECRET_VALUE" not in workflow_one.text
        workflow_report_one = workflow_one.json()
        run_one_id = workflow_report_one["workflow_run"]["workflow_run_id"]
        assert workflow_report_one["workflow_run"]["platform"] == "nextflow"
        assert workflow_report_one["reproducibility_status"] == "NOT_ASSESSED"
        assert workflow_report_one["evidence"]
        assert workflow_report_one["nodes"]
        assert workflow_report_one["limitations"]

        workflow_two = client.post(
            "/api/v1/workflows/import",
            json={"path": str(modified_workflow), "platform": "nextflow"},
        )
        assert workflow_two.status_code == 200, workflow_two.text
        run_two_id = workflow_two.json()["workflow_run"]["workflow_run_id"]
        assert run_one_id != run_two_id
        assert client.get(f"/api/v1/workflows/{run_one_id}/report").status_code == 200
        provenance = client.get(f"/api/v1/workflows/{run_one_id}/provenance")
        assert provenance.status_code == 200
        assert provenance.json()["nodes"]
        comparison = client.get(
            "/api/v1/workflows/compare",
            params={"left": run_one_id, "right": run_two_id},
        )
        assert comparison.status_code == 200, comparison.text
        comparison_payload = comparison.json()
        assert comparison_payload["comparison_state"] == "DIFFERENCES"
        changed_fields = {
            item["field"] for item in comparison_payload["differences"] if not item["equal"]
        }
        assert "parameter_fingerprint" in changed_fields
        assert comparison_payload["notice"]
        assert comparison_payload["limitations"]
        listed_workflows = client.get("/api/v1/workflows?limit=1&offset=0")
        assert listed_workflows.status_code == 200
        assert len(listed_workflows.json()) == 1

        gate_response = client.post(
            f"/api/v1/gate/artifacts/{artifact_id}/intake",
            json={
                "run_sentinel": False,
                "import_context": {"synthetic": True, "api_key": "GATE_SECRET_VALUE"},
                "actor": "api-e2e-operator",
                "source": "api-e2e-intake",
            },
        )
        assert gate_response.status_code == 200, gate_response.text
        assert "GATE_SECRET_VALUE" not in gate_response.text
        gate = gate_response.json()
        gate_id = gate["gate_id"]
        assert gate["state"] == "QUARANTINED"
        unavailable = client.get(f"/api/v1/gate/intakes/{gate_id}/evaluation")
        assert unavailable.status_code != 200
        assert unavailable.json()["error"]["code"] == "GATE_EVALUATION_UNAVAILABLE"

        evaluation_response = client.post(f"/api/v1/gate/intakes/{gate_id}/evaluate", json={})
        assert evaluation_response.status_code == 200, evaluation_response.text
        evaluation = evaluation_response.json()
        assert evaluation["outcome"] == "WARNING"
        assert evaluation["gate"]["state"] == "EVALUATED"
        assert evaluation["rule_results"]
        assert evaluation["evidence"]
        assert evaluation["limitations"]
        stored_evaluation = client.get(f"/api/v1/gate/intakes/{gate_id}/evaluation")
        assert stored_evaluation.status_code == 200, stored_evaluation.text
        assert stored_evaluation.json()["outcome"] == evaluation["outcome"]
        assert stored_evaluation.json()["evidence_digest"] == evaluation["evidence_digest"]
        pending_dashboard = client.get("/api/v1/dashboard").json()
        assert pending_dashboard["counts"]["pending_approval_count"] == 1
        assert pending_dashboard["counts"]["findings_total"] >= 1
        assert pending_dashboard["counts"]["workflow_runs_total"] >= 2
        assert set(pending_dashboard["counts"]["findings_by_status"]) >= {
            "PASS",
            "WARNING",
            "FAIL",
            "ERROR",
            "NOT_RUN",
            "NEEDS_REVIEW",
        }
        assert pending_dashboard["recent_artifacts"]
        assert pending_dashboard["pending_approvals"]
        assert pending_dashboard["limitations"]
        assert len(client.get("/api/v1/gate/intakes?limit=1&offset=0").json()) == 1

        approval_check_before = client.get(f"/api/v1/gate/intakes/{gate_id}/approval")
        assert approval_check_before.status_code == 200
        assert approval_check_before.json()["valid"] is False
        decision_response = client.post(
            f"/api/v1/gate/intakes/{gate_id}/decisions",
            json={
                "action": "APPROVE",
                "approver": "api-e2e-reviewer",
                "rationale": "Reviewed synthetic warnings before test export.",
            },
        )
        assert decision_response.status_code == 200, decision_response.text
        approval_report = decision_response.json()
        assert approval_report["gate"]["state"] == "APPROVED"
        assert approval_report["approval"]["action"] == "APPROVE"
        assert approval_report["approval"]["status"] == "ACTIVE"
        approval_check = client.get(f"/api/v1/gate/intakes/{gate_id}/approval")
        assert approval_check.status_code == 200
        assert approval_check.json()["valid"] is True
        assert client.get(f"/api/v1/gate/intakes/{gate_id}/approvals").status_code == 200

        export_response = client.post(
            f"/api/v1/gate/intakes/{gate_id}/exports",
            json={
                "destination": "api-transfer",
                "purpose": "Synthetic API test export",
                "exported_by": "api-e2e-reviewer",
                "export_context": {"api_key": "EXPORT_SECRET_VALUE"},
            },
        )
        assert export_response.status_code == 200, export_response.text
        assert "EXPORT_SECRET_VALUE" not in export_response.text
        export_record = export_response.json()
        export_id = export_record["export_id"]
        assert export_record["artifact_sha256"] == READS_SHA256
        assert export_record["included_files"]
        assert export_record["signature_algorithm"]
        assert "bundle_directory" not in export_record
        manifest_response = client.get(f"/api/v1/gate/exports/{export_id}/manifest")
        assert manifest_response.status_code == 200
        manifest_text = manifest_response.text
        assert "EXPORT_SECRET_VALUE" not in manifest_text
        assert json.loads(manifest_text)["artifact"]["sha256"] == READS_SHA256
        verify_response = client.get(f"/api/v1/gate/exports/{export_id}/verify")
        assert verify_response.status_code == 200, verify_response.text
        verification = verify_response.json()
        assert verification["valid"] is True, verification
        assert verification["checks"]
        assert verification["signer_certificate_sha256"]
        assert verification["limitations"]
        exports = client.get(f"/api/v1/gate/intakes/{gate_id}/exports")
        assert exports.status_code == 200
        assert exports.json()[0]["export_id"] == export_id
        final_dashboard = client.get("/api/v1/dashboard").json()
        assert final_dashboard["counts"]["pending_approval_count"] == 0
        assert final_dashboard["counts"]["gate_intakes_total"] == 1

        scenarios = client.get("/api/v1/chaos/scenarios")
        assert scenarios.status_code == 200
        assert any(item["scenario_id"] == "truncated-input-copy" for item in scenarios.json())
        first_chaos = client.post(
            "/api/v1/chaos/experiments",
            json={
                "scenario_id": "truncated-input-copy",
                "seed": 20261220,
                "target_id": "labrange-python-demo",
                "mode": "synthetic",
                "actor": "api-e2e-operator",
            },
        )
        assert first_chaos.status_code == 200, first_chaos.text
        second_chaos = client.post(
            "/api/v1/chaos/experiments",
            json={
                "scenario_id": "truncated-input-copy",
                "seed": 20261221,
                "target_id": "labrange-python-demo",
                "mode": "synthetic",
                "actor": "api-e2e-operator",
            },
        )
        assert second_chaos.status_code == 200, second_chaos.text
        cancel_response = client.post(f"/api/v1/jobs/{second_chaos.json()['job_id']}/cancel")
        assert cancel_response.status_code == 200, cancel_response.text
        first_finished = _wait_for_job(client, first_chaos.json()["job_id"])
        second_finished = _wait_for_job(client, second_chaos.json()["job_id"])
        assert first_finished["state"] == "SUCCEEDED", first_finished
        assert second_finished["state"] == "CANCELLED", second_finished
        chaos_result = first_finished["result"]
        assert chaos_result["synthetic"] is True
        assert chaos_result["result_state"] == "PASS"
        assert chaos_result["originals_unchanged"] is True
        experiment_id = chaos_result["experiment_id"]
        experiment = client.get(f"/api/v1/chaos/experiments/{experiment_id}")
        assert experiment.status_code == 200
        assert experiment.json()["result_state"] == "PASS"
        experiment_report = client.get(f"/api/v1/chaos/experiments/{experiment_id}/report")
        assert experiment_report.status_code == 200
        experiment_payload = experiment_report.json()
        assert "SYNTHETIC" in experiment_payload["notice"].upper()
        assert experiment_payload["originals_unchanged"] is True
        assert experiment_payload["baseline"]["phase"] == "baseline"
        assert experiment_payload["faulted"]["phase"] == "faulted"
        assert experiment_payload["recovery"]["phase"] == "recovery"
        assert experiment_payload["limitations"]
        listed_experiments = client.get("/api/v1/chaos/experiments?limit=1&offset=0")
        assert listed_experiments.status_code == 200
        assert len(listed_experiments.json()) == 1
        assert client.get("/api/v1/chaos/kill-switch").status_code == 200


def _configure_cli_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cert_path: Path,
    key_path: Path,
    trust_dir: Path,
) -> None:
    data_dir = tmp_path / "cli-data"
    monkeypatch.setenv("BIOSECLAB_DATA_DIR", str(data_dir))
    monkeypatch.setenv("BIOSECLAB_DATABASE_URL", f"sqlite:///{data_dir / 'bioseclab.sqlite3'}")
    monkeypatch.setenv("BIOSECLAB_FRONTEND_DIST_DIR", str(tmp_path / "no-frontend"))
    monkeypatch.setenv("BIOSECLAB_AUTO_MIGRATE", "true")
    monkeypatch.setenv("BIOSECLAB_EXECUTION_ALLOWED_EXECUTABLES", "")
    monkeypatch.setenv("BIOSECLAB_LABRANGE_FIXTURE_DIR", str(FIXTURES))
    monkeypatch.setenv("BIOSECLAB_GATE_SIGNING_CERTIFICATE_PATH", str(cert_path))
    monkeypatch.setenv("BIOSECLAB_GATE_SIGNING_PRIVATE_KEY_PATH", str(key_path))
    monkeypatch.setenv("BIOSECLAB_GATE_TRUST_DIR", str(trust_dir))


def test_end_to_end_cli_flow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cert_path, key_path, trust_dir = _signing_material(tmp_path)
    _configure_cli_env(tmp_path, monkeypatch, cert_path, key_path, trust_dir)
    modified_workflow = _modified_workflow_copy(tmp_path)
    runner = CliRunner()

    help_result = runner.invoke(cli_app, ["--help"])
    assert help_result.exit_code == 0, help_result.output
    for command in ("artifact", "sentinel", "parser", "workflow", "gate", "chaos", "report"):
        assert command in help_result.output

    ingest_result = runner.invoke(
        cli_app,
        [
            "artifact",
            "ingest",
            str(READS),
            "--source",
            "cli-e2e",
            "--context",
            "synthetic=true",
            "--context",
            "api_key=CLI_TOP_SECRET",
        ],
    )
    assert ingest_result.exit_code == 0, ingest_result.output
    assert "CLI_TOP_SECRET" not in ingest_result.stdout
    artifact = json.loads(ingest_result.stdout)
    artifact_id = artifact["artifact_id"]
    assert artifact["sha256"] == READS_SHA256

    listed_artifacts = runner.invoke(cli_app, ["artifact", "list"])
    assert listed_artifacts.exit_code == 0, listed_artifacts.output
    assert [item["artifact_id"] for item in json.loads(listed_artifacts.stdout)] == [artifact_id]
    shown_artifact = runner.invoke(cli_app, ["artifact", "show", artifact_id])
    assert shown_artifact.exit_code == 0, shown_artifact.output
    assert json.loads(shown_artifact.stdout)["sha256"] == READS_SHA256

    analysed = runner.invoke(cli_app, ["sentinel", "analyse", artifact_id])
    assert analysed.exit_code == 0, analysed.output
    sentinel_report = json.loads(analysed.stdout)
    analysis_run_id = sentinel_report["analysis_run_id"]
    assert sentinel_report["result_state"] == "WARNING"
    assert sentinel_report["parser_comparison"]["observations"]
    assert sentinel_report["limitations"]

    compare_output = tmp_path / "parser-comparison.json"
    parser_compared = runner.invoke(
        cli_app,
        ["parser", "compare", artifact_id, "--report-json", str(compare_output)],
    )
    assert parser_compared.exit_code == 0, parser_compared.output
    parser_payload = json.loads(parser_compared.stdout)
    assert parser_payload["parser_comparison"]["observations"]
    assert json.loads(compare_output.read_text(encoding="utf-8")) == parser_payload

    workflow_first = runner.invoke(
        cli_app,
        [
            "workflow",
            "import",
            str(WORKFLOW_RUN),
            "--platform",
            "nextflow",
            "--context",
            "api_key=CLI_WORKFLOW_SECRET",
        ],
    )
    assert workflow_first.exit_code == 0, workflow_first.output
    assert "CLI_WORKFLOW_SECRET" not in workflow_first.stdout
    workflow_one = json.loads(workflow_first.stdout)
    run_one_id = workflow_one["workflow_run"]["workflow_run_id"]
    assert workflow_one["reproducibility_status"] == "NOT_ASSESSED"
    workflow_second = runner.invoke(
        cli_app,
        ["workflow", "import", str(modified_workflow), "--platform", "nextflow"],
    )
    assert workflow_second.exit_code == 0, workflow_second.output
    run_two_id = json.loads(workflow_second.stdout)["workflow_run"]["workflow_run_id"]
    assert run_one_id != run_two_id
    workflow_compared = runner.invoke(
        cli_app,
        ["workflow", "compare", run_one_id, run_two_id],
    )
    assert workflow_compared.exit_code == 0, workflow_compared.output
    workflow_comparison = json.loads(workflow_compared.stdout)
    assert workflow_comparison["comparison_state"] == "DIFFERENCES"
    assert workflow_comparison["limitations"]
    workflow_listed = runner.invoke(cli_app, ["workflow", "list"])
    assert workflow_listed.exit_code == 0, workflow_listed.output
    assert len(json.loads(workflow_listed.stdout)) == 2

    gate_intake = runner.invoke(
        cli_app,
        [
            "gate",
            "intake-artifact",
            artifact_id,
            "--no-sentinel",
            "--context",
            "api_key=CLI_GATE_SECRET",
        ],
    )
    assert gate_intake.exit_code == 0, gate_intake.output
    assert "CLI_GATE_SECRET" not in gate_intake.stdout
    gate = json.loads(gate_intake.stdout)
    gate_id = gate["gate_id"]
    assert gate["state"] == "QUARANTINED"
    gate_listed = runner.invoke(cli_app, ["gate", "list"])
    assert gate_listed.exit_code == 0, gate_listed.output
    assert [item["gate_id"] for item in json.loads(gate_listed.stdout)] == [gate_id]

    evaluated = runner.invoke(cli_app, ["gate", "evaluate", gate_id])
    assert evaluated.exit_code == 0, evaluated.output
    evaluation = json.loads(evaluated.stdout)
    assert evaluation["outcome"] == "WARNING"
    assert evaluation["gate"]["state"] == "EVALUATED"
    assert evaluation["rule_results"]
    approved = runner.invoke(
        cli_app,
        [
            "gate",
            "approve",
            gate_id,
            "--approver",
            "cli-e2e-reviewer",
            "--rationale",
            "Reviewed synthetic warnings before test export.",
        ],
    )
    assert approved.exit_code == 0, approved.output
    approval = json.loads(approved.stdout)
    assert approval["gate"]["state"] == "APPROVED"
    assert approval["approval"]["action"] == "APPROVE"

    exported = runner.invoke(
        cli_app,
        [
            "gate",
            "export",
            gate_id,
            "--destination",
            "cli-transfer",
            "--purpose",
            "Synthetic CLI test export",
            "--exported-by",
            "cli-e2e-reviewer",
            "--context",
            "api_key=CLI_EXPORT_SECRET",
        ],
    )
    assert exported.exit_code == 0, exported.output
    assert "CLI_EXPORT_SECRET" not in exported.stdout
    export_record = json.loads(exported.stdout)
    export_id = export_record["export_id"]
    bundle_directory = Path(export_record["bundle_directory"])
    assert bundle_directory.is_dir()
    manifest = runner.invoke(cli_app, ["gate", "manifest", export_id])
    assert manifest.exit_code == 0, manifest.output
    assert "CLI_EXPORT_SECRET" not in manifest.stdout
    manifest_payload = json.loads(manifest.stdout)
    assert manifest_payload["artifact"]["sha256"] == READS_SHA256
    verified = runner.invoke(cli_app, ["gate", "verify", str(bundle_directory)])
    assert verified.exit_code == 0, verified.output
    verification = json.loads(verified.stdout)
    assert verification["valid"] is True, verification
    assert verification["checks"]
    exports = runner.invoke(cli_app, ["gate", "exports", gate_id])
    assert exports.exit_code == 0, exports.output
    assert json.loads(exports.stdout)[0]["export_id"] == export_id

    chaos_report_path = tmp_path / "chaos-report.json"
    chaos_run = runner.invoke(
        cli_app,
        [
            "chaos",
            "run",
            "truncated-input-copy",
            "--seed",
            "20261220",
            "--report-json",
            str(chaos_report_path),
        ],
    )
    assert chaos_run.exit_code == 0, chaos_run.output
    chaos_report = json.loads(chaos_run.stdout)
    experiment_id = chaos_report["experiment"]["experiment_id"]
    assert chaos_report["synthetic"] is True
    assert chaos_report["result_state"] == "PASS"
    assert chaos_report["originals_unchanged"] is True
    assert json.loads(chaos_report_path.read_text(encoding="utf-8")) == chaos_report
    chaos_listed = runner.invoke(cli_app, ["chaos", "list"])
    assert chaos_listed.exit_code == 0, chaos_listed.output
    assert json.loads(chaos_listed.stdout)[0]["experiment_id"] == experiment_id

    sentinel_export = tmp_path / "sentinel-report.json"
    sentinel_export_result = runner.invoke(
        cli_app,
        [
            "report",
            "export",
            "--kind",
            "sentinel",
            "--id",
            analysis_run_id,
            "--format",
            "json",
            "--output",
            str(sentinel_export),
        ],
    )
    assert sentinel_export_result.exit_code == 0, sentinel_export_result.output
    exported_sentinel = json.loads(sentinel_export.read_text(encoding="utf-8"))
    assert exported_sentinel["envelope_type"] == "bioseclab.report_envelope"
    assert exported_sentinel["report_kind"] == "sentinel"
    assert exported_sentinel["payload"]["analysis_run_id"] == analysis_run_id
    assert exported_sentinel["metadata"]["artifact_digests"] == [READS_SHA256]
    assert exported_sentinel["metadata"]["tool_plugin_versions"]
    assert exported_sentinel["metadata"]["configuration_versions"]
    assert exported_sentinel["metadata"]["timestamps"]
    assert exported_sentinel["metadata"]["result_state"] == "WARNING"
    assert exported_sentinel["metadata"]["evidence_refs"]
    assert exported_sentinel["metadata"]["limitations"]
    sentinel_html = tmp_path / "sentinel-report.html"
    sentinel_html_result = runner.invoke(
        cli_app,
        [
            "report",
            "export",
            "--kind",
            "sentinel",
            "--id",
            analysis_run_id,
            "--format",
            "html",
            "--output",
            str(sentinel_html),
        ],
    )
    assert sentinel_html_result.exit_code == 0, sentinel_html_result.output
    html_text = sentinel_html.read_text(encoding="utf-8")
    assert "<html" in html_text.lower()
    assert READS_SHA256 in html_text

    workflow_export = tmp_path / "workflow-report.json"
    workflow_export_result = runner.invoke(
        cli_app,
        [
            "report",
            "export",
            "--kind",
            "workflow",
            "--id",
            run_one_id,
            "--output",
            str(workflow_export),
        ],
    )
    assert workflow_export_result.exit_code == 0, workflow_export_result.output
    exported_workflow = json.loads(workflow_export.read_text(encoding="utf-8"))
    assert exported_workflow["report_kind"] == "workflow"
    assert exported_workflow["payload"]["workflow_run"]["workflow_run_id"] == run_one_id
    assert exported_workflow["metadata"]["artifact_digests"]

    chaos_export = tmp_path / "chaos-export.json"
    chaos_export_result = runner.invoke(
        cli_app,
        [
            "report",
            "export",
            "--kind",
            "chaos",
            "--id",
            experiment_id,
            "--output",
            str(chaos_export),
        ],
    )
    assert chaos_export_result.exit_code == 0, chaos_export_result.output
    exported_chaos = json.loads(chaos_export.read_text(encoding="utf-8"))
    assert exported_chaos["report_kind"] == "chaos"
    assert exported_chaos["payload"]["synthetic"] is True
    assert exported_chaos["metadata"]["tool_plugin_versions"]
    assert exported_chaos["metadata"]["evidence_refs"]

    gate_export = tmp_path / "gate-report.json"
    gate_export_result = runner.invoke(
        cli_app,
        [
            "report",
            "export",
            "--kind",
            "gate",
            "--id",
            gate_id,
            "--output",
            str(gate_export),
        ],
    )
    assert gate_export_result.exit_code == 0, gate_export_result.output
    exported_gate = json.loads(gate_export.read_text(encoding="utf-8"))
    assert exported_gate["report_kind"] == "gate"
    assert exported_gate["payload"]["gate"]["gate_id"] == gate_id
    assert READS_SHA256 in exported_gate["metadata"]["artifact_digests"]
    gate_subjects = [
        item for item in exported_gate["metadata"]["artifacts"] if item["role"] == "subject"
    ]
    assert gate_subjects[0]["sha256"] == READS_SHA256

    bad_kind = runner.invoke(
        cli_app,
        [
            "report",
            "export",
            "--kind",
            "unknown",
            "--id",
            gate_id,
            "--output",
            str(tmp_path / "bad.json"),
        ],
    )
    assert bad_kind.exit_code == 2
    assert "REPORT_KIND_INVALID" in _cli_text(bad_kind)
    workflow_html = tmp_path / "workflow-report.html"
    workflow_html_result = runner.invoke(
        cli_app,
        [
            "report",
            "export",
            "--kind",
            "workflow",
            "--id",
            run_one_id,
            "--format",
            "html",
            "--output",
            str(workflow_html),
        ],
    )
    assert workflow_html_result.exit_code == 0, workflow_html_result.output
    workflow_html_text = workflow_html.read_text(encoding="utf-8")
    assert "<html" in workflow_html_text.lower()
    assert "Content-Security-Policy" in workflow_html_text
    assert run_one_id in workflow_html_text
    bad_format = runner.invoke(
        cli_app,
        [
            "report",
            "export",
            "--kind",
            "workflow",
            "--id",
            run_one_id,
            "--format",
            "pdf",
            "--output",
            str(tmp_path / "bad.pdf"),
        ],
    )
    assert bad_format.exit_code == 2
    assert "REPORT_FORMAT_INVALID" in _cli_text(bad_format)
    missing_artifact = runner.invoke(cli_app, ["parser", "compare", "missing-artifact"])
    assert missing_artifact.exit_code == 1
    assert "not found" in _cli_text(missing_artifact).lower()
    missing_report = runner.invoke(
        cli_app,
        [
            "report",
            "export",
            "--kind",
            "gate",
            "--id",
            "missing-gate",
            "--output",
            str(tmp_path / "missing.json"),
        ],
    )
    assert missing_report.exit_code == 1
    assert "not found" in _cli_text(missing_report).lower()

    artifact_digest = hashlib.sha256(READS.read_bytes()).hexdigest()
    assert artifact_digest == READS_SHA256
