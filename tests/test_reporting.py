from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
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
from bioseclab.core.redaction import (
    REDACTED,
    REDACTED_ENV,
    REDACTED_HOST_PATH,
    REDACTED_SAMPLE_ID,
    REDACTED_SENSITIVE,
    RedactionPolicy,
    SecretRedactor,
    build_redactor,
)
from bioseclab.domain import ResultState
from bioseclab.errors import BioSecLabError
from bioseclab.modules.chaos_lab import ChaosLabService
from bioseclab.modules.chaos_lab.models import ExperimentReport
from bioseclab.modules.gate import GateService
from bioseclab.modules.gate.crypto import GateCrypto
from bioseclab.modules.gate.models import GateEvaluationReport, GateIntake
from bioseclab.modules.labrange import LabRangeService
from bioseclab.modules.reporting import (
    BUNDLE_LIMITATIONS,
    REPORT_SAFETY_NOTICE,
    REPORT_TEMPLATE_VERSION,
    STANDARD_FILES,
    BundleRequest,
    EvidenceBundleManifest,
    ReportArtifactRef,
    ReportConfigurationRef,
    ReportEnvelope,
    ReportingError,
    ReportingService,
    ReportMetadata,
    ReportToolRef,
    build_cyclonedx_sbom,
    build_in_toto_statement,
    build_ro_crate,
    build_sarif,
    build_spdx_sbom,
    render_report_html,
    verify_evidence_bundle,
)
from bioseclab.modules.reporting.schemas import report_schema_documents, serialize_schema
from bioseclab.modules.reporting.standards import build_standard
from bioseclab.modules.sentinel import ArtifactIntakeService, ArtifactStore, SentinelService
from bioseclab.modules.sentinel.models import SentinelReport
from bioseclab.modules.workflow_assurance import WorkflowAssuranceService
from bioseclab.modules.workflow_assurance.models import WorkflowImportReport
from support import make_symlink_or_skip, resolve_openssl_or_skip

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "labrange"
READS = FIXTURES / "reads.fastq"
WORKFLOW_RUN = FIXTURES / "workflow_run"
WORKFLOW_COMPLETE = ROOT / "tests" / "fixtures" / "workflow" / "nextflow_complete"
VALID_FASTQ = ROOT / "tests" / "fixtures" / "sentinel" / "valid.fastq"
READS_SHA256 = hashlib.sha256(READS.read_bytes()).hexdigest()


def _canonical_sha256(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _make_certificate(directory: Path, name: str = "signer") -> tuple[Path, Path]:
    openssl = resolve_openssl_or_skip()
    key_path = directory / f"{name}-key.pem"
    cert_path = directory / f"{name}-cert.pem"
    created = subprocess.run(
        [
            openssl,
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
            f"/CN=BioSecLab {name}",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if created.returncode != 0:
        pytest.skip(f"OpenSSL certificate creation failed: {created.stderr[:200]}")
    return cert_path, key_path


@dataclass
class Stack:
    settings: Settings
    reporting: ReportingService
    sentinel: SentinelService
    workflow: WorkflowAssuranceService
    chaos: ChaosLabService
    gate: GateService
    intake: ArtifactIntakeService
    store: ArtifactStore
    audit: AuditService
    session_factory: sessionmaker[Session]
    redactor: SecretRedactor

    def reporting_with(
        self,
        *,
        redactor: SecretRedactor | None = None,
        crypto: GateCrypto | None = None,
        workflow: WorkflowAssuranceService | None = None,
    ) -> ReportingService:
        return ReportingService(
            sentinel=self.sentinel,
            workflow=workflow or self.workflow,
            chaos=self.chaos,
            gate=self.gate,
            store=self.store,
            settings=self.settings,
            redactor=redactor or self.redactor,
            crypto=crypto,
        )


@pytest.fixture
def stack(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
) -> Stack:
    redactor = build_redactor(settings)
    workflow = WorkflowAssuranceService(
        session_factory, audit=audit_service, settings=settings, redactor=redactor
    )
    gate = GateService(
        session_factory,
        store=artifact_store,
        audit=audit_service,
        intake=intake_service,
        settings=settings,
        sentinel=sentinel_service,
        workflow=workflow,
        redactor=redactor,
    )
    chaos = ChaosLabService(
        session_factory,
        audit=audit_service,
        settings=settings,
        labrange=LabRangeService(FIXTURES),
        redactor=redactor,
    )
    reporting = ReportingService(
        sentinel=sentinel_service,
        workflow=workflow,
        chaos=chaos,
        gate=gate,
        store=artifact_store,
        settings=settings,
        redactor=redactor,
    )
    return Stack(
        settings=settings,
        reporting=reporting,
        sentinel=sentinel_service,
        workflow=workflow,
        chaos=chaos,
        gate=gate,
        intake=intake_service,
        store=artifact_store,
        audit=audit_service,
        session_factory=session_factory,
        redactor=redactor,
    )


@dataclass
class Seeded:
    artifact_id: str
    sentinel: SentinelReport
    workflow: WorkflowImportReport
    gate_intake: GateIntake
    gate_eval: GateEvaluationReport
    chaos: ExperimentReport

    @property
    def ids(self) -> dict[str, str]:
        return {
            "sentinel": self.sentinel.analysis_run_id,
            "parser_comparison": self.sentinel.analysis_run_id,
            "workflow": self.workflow.workflow_run.workflow_run_id,
            "chaos": self.chaos.experiment.experiment_id,
            "gate": self.gate_eval.gate.gate_id,
        }


def _seed(stack: Stack, *, gate_id: str | None = None) -> Seeded:
    artifact = stack.intake.intake_file(
        READS,
        source="reporting-test",
        context={"sample_id": "SYN-4242", "api_key": "INTAKE_SECRET"},
    )
    sentinel = stack.sentinel.run_analysis(artifact.artifact_id)
    workflow = stack.workflow.import_run(WORKFLOW_RUN, platform="nextflow")
    intake = stack.gate.intake_artifact(artifact.artifact_id, run_sentinel=False)
    if gate_id is not None:
        intake = stack.gate.get_gate(gate_id)
    evaluation = stack.gate.evaluate(intake.gate_id)
    chaos = stack.chaos.run_experiment("truncated-input-copy", seed=20261220)
    return Seeded(
        artifact_id=artifact.artifact_id,
        sentinel=sentinel,
        workflow=workflow,
        gate_intake=intake,
        gate_eval=evaluation,
        chaos=chaos,
    )


def _bundle_files(directory: Path) -> set[str]:
    return {
        path.relative_to(directory).as_posix() for path in directory.rglob("*") if path.is_file()
    }


def _assert_metadata_complete(envelope: ReportEnvelope) -> None:
    metadata = envelope.metadata
    assert envelope.template_version == REPORT_TEMPLATE_VERSION
    assert metadata.report_kind == envelope.report_kind
    assert metadata.artifact_digests
    assert metadata.artifacts
    assert all(item.sha256 in metadata.artifact_digests for item in metadata.artifacts)
    assert any(
        item.kind == "generator" and item.identifier == "bioseclab"
        for item in metadata.tool_plugin_versions
    )
    config_kinds = {item.kind for item in metadata.configuration_versions}
    assert {"report_schema", "template"} <= config_kinds
    assert metadata.timestamps
    assert isinstance(metadata.result_state, ResultState)
    assert metadata.evidence_refs
    assert metadata.limitations
    assert metadata.safety_notice
    assert envelope.payload_digest == _canonical_sha256(envelope.payload)


# ------------------------------------------------------------------ envelopes


def test_all_report_kinds_build_complete_deterministic_envelopes(stack: Stack) -> None:
    seeded = _seed(stack)
    for kind, report_id in seeded.ids.items():
        envelope = stack.reporting.build_envelope(kind, report_id)
        _assert_metadata_complete(envelope)
        assert envelope.envelope_type == "bioseclab.report_envelope"
        assert envelope.report_kind == kind
        assert envelope.report_id == report_id
        assert envelope.schema_version == "1.0"
        payload_json = stack.reporting.render_json(envelope)
        assert payload_json == stack.reporting.render_json(envelope)
        assert payload_json.endswith("\n")
        parsed = json.loads(payload_json)
        assert parsed["payload"] == envelope.payload
        html = stack.reporting.render_html(envelope)
        assert html == stack.reporting.render_html(envelope)
        assert html.startswith("<!DOCTYPE html>")
        assert REPORT_TEMPLATE_VERSION in html
        assert report_id in html
        assert "Content-Security-Policy" in html
        assert REPORT_SAFETY_NOTICE.split(".")[0][:30] in html

    parser_envelope = stack.reporting.build_envelope("parser_comparison", seeded.ids["sentinel"])
    _assert_metadata_complete(parser_envelope)
    assert parser_envelope.payload["observations"]
    assert parser_envelope.payload["format"] == "FASTQ"
    workflow_envelope = stack.reporting.build_envelope("workflow", seeded.ids["workflow"])
    assert any(item.kind == "tool" for item in workflow_envelope.metadata.tool_plugin_versions)
    gate_envelope = stack.reporting.build_envelope("gate", seeded.ids["gate"])
    policy_configs = [
        item for item in gate_envelope.metadata.configuration_versions if item.kind == "policy"
    ]
    assert policy_configs and policy_configs[0].fingerprint
    assert seeded.gate_eval.policy_fingerprint in {
        item.fingerprint for item in gate_envelope.metadata.configuration_versions
    }

    with pytest.raises(ReportingError) as invalid_kind:
        stack.reporting.build_envelope("unknown", seeded.ids["sentinel"])
    assert invalid_kind.value.code == "REPORT_KIND_INVALID"
    with pytest.raises(BioSecLabError) as missing:
        stack.reporting.build_envelope("workflow", "missing-workflow-run")
    assert missing.value.code


def test_html_renderer_escapes_untrusted_values() -> None:
    payload: dict[str, Any] = {
        "message": "<script>alert('xss')</script>",
        "nested": {"value": "a & b < c > d", "items": ['"><img src=x onerror=1>']},
    }
    metadata = ReportMetadata(
        report_kind="sentinel",
        report_id="escape-check",
        template_version=REPORT_TEMPLATE_VERSION,
        source_schema_version="1.0",
        generated_at="2026-12-20T00:00:00Z",
        artifact_digests=[READS_SHA256],
        artifacts=[ReportArtifactRef(name="reads.fastq", sha256=READS_SHA256, role="subject")],
        tool_plugin_versions=[
            ReportToolRef(kind="generator", identifier="bioseclab", version="test")
        ],
        configuration_versions=[
            ReportConfigurationRef(kind="report_schema", identifier="sentinel", version="1.0")
        ],
        timestamps={"report_generated_at": "2026-12-20T00:00:00Z"},
        result_state=ResultState.WARNING,
        evidence_refs=["evidence-escape"],
        limitations=["Synthetic escaping test."],
    )
    envelope = ReportEnvelope(
        report_kind="sentinel",
        report_id="escape-check",
        template_version=REPORT_TEMPLATE_VERSION,
        metadata=metadata,
        payload_digest=_canonical_sha256(payload),
        payload=payload,
    )
    html = render_report_html(envelope)
    assert "<script>alert" not in html
    assert "&lt;script&gt;alert" in html
    assert "<img src=x" not in html
    assert "a &amp; b &lt; c &gt; d" in html
    assert "Content-Security-Policy" in html
    assert "default-src" in html


# ------------------------------------------------------------------ bundles


def test_bundle_export_without_artifact_is_portable_and_verified(
    stack: Stack, tmp_path: Path
) -> None:
    seeded = _seed(stack)
    sentinel_id = seeded.ids["sentinel"]
    output = tmp_path / "sentinel-bundle"
    request = BundleRequest(report_kind="sentinel", report_id=sentinel_id)
    result = stack.reporting.export_bundle(request, output_directory=output)
    assert result.signed is False
    assert result.export_verification_passed is True
    assert result.bundle_schema_version == "1.0"
    assert sorted(_bundle_files(output)) == [
        "evidence/evidence-index.json",
        "manifest.json",
        "reports/sentinel.report.html",
        "reports/sentinel.report.json",
        "standards/attestation.intoto.json",
    ]
    manifest = EvidenceBundleManifest.model_validate(
        json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    )
    assert manifest.bundle_type == "bioseclab.evidence_bundle"
    assert manifest.signatures.signed is False
    assert manifest.artifacts
    assert all(
        artifact.included is False and artifact.path is None for artifact in manifest.artifacts
    )
    assert [entry.path for entry in manifest.files] == [
        "evidence/evidence-index.json",
        "reports/sentinel.report.html",
        "reports/sentinel.report.json",
        "standards/attestation.intoto.json",
    ]
    assert "manifest.json" not in {entry.path for entry in manifest.files}
    assert manifest.limitations == BUNDLE_LIMITATIONS
    listed = {entry.path for entry in manifest.files}
    assert all(not path.startswith("signatures/") for path in listed)
    envelope = ReportEnvelope.model_validate(
        json.loads((output / "reports" / "sentinel.report.json").read_text(encoding="utf-8"))
    )
    assert envelope.metadata.report_kind == "sentinel"
    assert envelope.payload_digest == _canonical_sha256(envelope.payload)
    assert (output / "reports" / "sentinel.report.json").read_text(
        encoding="utf-8"
    ) == stack.reporting.render_json(stack.reporting.build_envelope("sentinel", sentinel_id))
    assert (output / "reports" / "sentinel.report.html").read_text(
        encoding="utf-8"
    ) == stack.reporting.render_html(stack.reporting.build_envelope("sentinel", sentinel_id))

    verification = verify_evidence_bundle(output)
    assert verification.valid is True
    assert verification.integrity_valid is True
    assert verification.signature_status == "NOT_SIGNED"
    assert verification.reasons == []
    assert verification.file_count == 4
    assert verification.report_count == 1
    assert verification.included_artifact_count == 0
    assert verification.trusted_root_count == 0
    assert all(result.ok for result in verification.file_results)
    assert READS_SHA256 in verification.artifact_digests

    with pytest.raises(ReportingError) as not_empty:
        stack.reporting.export_bundle(request, output_directory=output)
    assert not_empty.value.code == "BUNDLE_OUTPUT_NOT_EMPTY"

    second_output = tmp_path / "sentinel-bundle-second"
    second = stack.reporting.export_bundle(request, output_directory=second_output)
    assert second.bundle_id != result.bundle_id
    assert (second_output / "reports" / "sentinel.report.json").read_bytes() == (
        output / "reports" / "sentinel.report.json"
    ).read_bytes()
    assert (second_output / "reports" / "sentinel.report.html").read_bytes() == (
        output / "reports" / "sentinel.report.html"
    ).read_bytes()


def test_bundle_with_explicit_artifact_and_standard_files(stack: Stack, tmp_path: Path) -> None:
    seeded = _seed(stack)
    gate_id = seeded.ids["gate"]
    output = tmp_path / "gate-bundle"
    request = BundleRequest(
        report_kind="gate",
        report_id=gate_id,
        include_html=False,
        include_artifact=True,
        standards=["sarif"],
    )
    result = stack.reporting.export_bundle(request, output_directory=output)
    files = _bundle_files(output)
    artifact_path = f"artifacts/{READS_SHA256}/{READS.name}"
    assert artifact_path in files
    assert "reports/gate.report.html" not in files
    assert "standards/findings.sarif" in files
    assert (output / artifact_path).read_bytes() == READS.read_bytes()
    included_artifact_files = [path for path in files if path.startswith("artifacts/")]
    assert included_artifact_files == [artifact_path]
    manifest = EvidenceBundleManifest.model_validate(
        json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    )
    included_entries = [entry for entry in manifest.artifacts if entry.included]
    assert included_entries
    assert {entry.path for entry in included_entries} == {artifact_path}
    assert any(entry.included for entry in result.artifacts)
    verification = verify_evidence_bundle(output)
    assert verification.valid is True
    assert verification.included_artifact_count == 1
    assert READS_SHA256 in verification.artifact_digests
    sarif = json.loads((output / "standards" / "findings.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "BioSecLab"

    workflow_output = tmp_path / "workflow-artifact"
    with pytest.raises(ReportingError) as no_artifact:
        stack.reporting.export_bundle(
            BundleRequest(
                report_kind="workflow",
                report_id=seeded.ids["workflow"],
                include_artifact=True,
            ),
            output_directory=workflow_output,
        )
    assert no_artifact.value.code == "BUNDLE_ARTIFACT_UNAVAILABLE"

    with pytest.raises(ReportingError) as unsopported_standard:
        stack.reporting.export_bundle(
            BundleRequest(
                report_kind="workflow",
                report_id=seeded.ids["workflow"],
                standards=["sarif"],
            ),
            output_directory=tmp_path / "workflow-sarif",
        )
    assert unsopported_standard.value.code == "STANDARD_UNSUPPORTED"

    unsigned_signing = tmp_path / "signed-without-config"
    with pytest.raises(BioSecLabError) as no_signer:
        stack.reporting.export_bundle(
            BundleRequest(report_kind="sentinel", report_id=seeded.ids["sentinel"], sign=True),
            output_directory=unsigned_signing,
        )
    assert no_signer.value.code


def test_bundle_verifier_detects_tampering_and_structural_problems(
    stack: Stack, tmp_path: Path
) -> None:
    seeded = _seed(stack)
    baseline = tmp_path / "baseline"
    stack.reporting.export_bundle(
        BundleRequest(
            report_kind="gate",
            report_id=seeded.ids["gate"],
            include_artifact=True,
            standards=["sarif"],
        ),
        output_directory=baseline,
    )

    def copy_case(name: str) -> Path:
        target = tmp_path / name
        shutil.copytree(baseline, target)
        return target

    tampered_report = copy_case("tampered-report")
    report_path = tampered_report / "reports" / "gate.report.json"
    report_path.chmod(0o600)
    report_path.write_text(report_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
    verification = verify_evidence_bundle(tampered_report)
    assert verification.valid is False
    assert verification.integrity_valid is False
    assert any("Digest mismatch" in reason for reason in verification.reasons)

    missing_file = copy_case("missing-file")
    missing_report = missing_file / "reports" / "gate.report.html"
    missing_report.chmod(0o600)
    missing_report.unlink()
    verification = verify_evidence_bundle(missing_file)
    assert verification.valid is False
    assert any("missing" in reason.lower() for reason in verification.reasons)

    unexpected_file = copy_case("unexpected-file")
    (unexpected_file / "extra.txt").write_text("unlisted", encoding="utf-8")
    verification = verify_evidence_bundle(unexpected_file)
    assert verification.valid is False
    assert any("unlisted file" in reason.lower() for reason in verification.reasons)

    tampered_artifact = copy_case("tampered-artifact")
    artifact_path = tampered_artifact / f"artifacts/{READS_SHA256}/{READS.name}"
    artifact_path.chmod(0o600)
    artifact_path.write_bytes(artifact_path.read_bytes() + b"tamper")
    verification = verify_evidence_bundle(tampered_artifact)
    assert verification.valid is False
    assert verification.file_results
    assert any(
        not result.ok and result.path.endswith(READS.name) for result in verification.file_results
    )

    symlink_case = copy_case("symlink")
    make_symlink_or_skip("/etc/hostname", symlink_case / "extra-link")
    verification = verify_evidence_bundle(symlink_case)
    assert verification.valid is False
    assert any("symbolic link" in reason.lower() for reason in verification.reasons)

    manifest_case = copy_case("manifest-tamper")
    manifest_path = manifest_case / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"][0]["path"] = "../outside.json"
    manifest_path.chmod(0o600)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    verification = verify_evidence_bundle(manifest_case)
    assert verification.valid is False
    assert any(
        "unsafe" in reason.lower() or "digest mismatch" in reason.lower()
        for reason in verification.reasons
    )

    version_case = copy_case("bundle-version")
    manifest_path = version_case / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["bundle_schema_version"] = "9.9"
    manifest_path.chmod(0o600)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    verification = verify_evidence_bundle(version_case)
    assert verification.valid is False
    assert any("schema version" in reason.lower() for reason in verification.reasons)

    malformed_case = copy_case("malformed-manifest")
    manifest_path = malformed_case / "manifest.json"
    manifest_path.chmod(0o600)
    manifest_path.write_text("{not-json", encoding="utf-8")
    verification = verify_evidence_bundle(malformed_case)
    assert verification.valid is False
    assert verification.integrity_valid is False
    assert verification.reasons

    missing_dir = verify_evidence_bundle(tmp_path / "does-not-exist")
    assert missing_dir.valid is False
    assert missing_dir.reasons


def test_bundle_signing_trust_and_offline_cli_verification(
    stack: Stack, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cert_path, key_path = _make_certificate(tmp_path, "signer")
    wrong_cert_path, _wrong_key = _make_certificate(tmp_path, "wrong")
    trust_dir = tmp_path / "trust"
    trust_dir.mkdir()
    shutil.copy(cert_path, trust_dir / "signer.pem")
    seeded = _seed(stack)
    crypto = GateCrypto(certificate_path=cert_path, private_key_path=key_path)
    reporting = stack.reporting_with(crypto=crypto)
    output = tmp_path / "signed-bundle"
    result = reporting.export_bundle(
        BundleRequest(
            report_kind="sentinel",
            report_id=seeded.ids["sentinel"],
            include_artifact=True,
            sign=True,
        ),
        output_directory=output,
    )
    assert result.signed is True
    files = _bundle_files(output)
    assert {
        "signatures/manifest.sig.pem",
        "signatures/attestation.intoto.sig.pem",
        "signatures/signer-cert.pem",
    } <= files
    manifest = EvidenceBundleManifest.model_validate(
        json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    )
    assert manifest.signatures.signed is True
    assert manifest.signatures.manifest_signature_path == "signatures/manifest.sig.pem"
    assert manifest.signatures.attestation_signature_path == "signatures/attestation.intoto.sig.pem"
    assert (
        manifest.signatures.signer_certificate_sha256
        == hashlib.sha256(cert_path.read_bytes()).hexdigest()
    )
    assert manifest.signatures.signature_algorithm
    assert manifest.signatures.limitations
    assert all(not entry.path.startswith("signatures/") for entry in manifest.files)

    no_trust = verify_evidence_bundle(output)
    assert no_trust.valid is False
    assert no_trust.integrity_valid is True
    assert no_trust.signature_status == "UNVERIFIED_NO_TRUST"
    assert any("trust" in reason.lower() for reason in no_trust.reasons)

    trusted = verify_evidence_bundle(output, trust_paths=[cert_path])
    assert trusted.valid is True
    assert trusted.integrity_valid is True
    assert trusted.signature_status == "VALID"
    assert trusted.reasons == []
    assert trusted.trusted_root_count == 1
    assert trusted.signature_algorithm

    trusted_by_dir = verify_evidence_bundle(output, trust_dir=trust_dir)
    assert trusted_by_dir.valid is True
    assert trusted_by_dir.signature_status == "VALID"

    wrong_trust = verify_evidence_bundle(output, trust_paths=[wrong_cert_path])
    assert wrong_trust.valid is False
    assert wrong_trust.integrity_valid is True
    assert wrong_trust.signature_status == "INVALID"
    assert wrong_trust.reasons

    tampered_manifest = tmp_path / "signed-tampered-manifest"
    shutil.copytree(output, tampered_manifest)
    manifest_path = tampered_manifest / "manifest.json"
    manifest_path.chmod(0o600)
    manifest_path.write_text(manifest_path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    tampered = verify_evidence_bundle(tampered_manifest, trust_paths=[cert_path])
    assert tampered.valid is False
    assert tampered.signature_status == "INVALID"

    tampered_attestation = tmp_path / "signed-tampered-attestation"
    shutil.copytree(output, tampered_attestation)
    attestation_path = tampered_attestation / "standards" / "attestation.intoto.json"
    attestation_path.chmod(0o600)
    attestation_path.write_text(
        attestation_path.read_text(encoding="utf-8") + " ", encoding="utf-8"
    )
    tampered_sig = verify_evidence_bundle(tampered_attestation, trust_paths=[cert_path])
    assert tampered_sig.valid is False
    assert tampered_sig.integrity_valid is False
    assert tampered_sig.signature_status == "INVALID"

    offline_root = tmp_path / "offline"
    offline_root.mkdir()
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(offline_root),
        "BIOSECLAB_DATA_DIR": str(offline_root / "no-data"),
        "BIOSECLAB_DATABASE_URL": f"sqlite:///{offline_root / 'missing-dir' / 'none.sqlite3'}",
        "BIOSECLAB_AUTO_MIGRATE": "false",
        "BIOSECLAB_GATE_TRUST_DIR": str(trust_dir),
        "BIOSECLAB_GATE_SIGNING_CERTIFICATE_PATH": "",
        "BIOSECLAB_GATE_SIGNING_PRIVATE_KEY_PATH": "",
    }
    if os.name == "nt":
        for variable in ("SYSTEMROOT", "WINDIR", "COMSPEC"):
            if variable in os.environ:
                env[variable] = os.environ[variable]

    def run_cli(
        *arguments: str, environment: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "bioseclab.cli", *arguments],
            cwd=ROOT,
            env=environment or env,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

    verified = run_cli("report", "verify-bundle", str(output))
    assert verified.returncode == 0, verified.stderr
    payload = json.loads(verified.stdout)
    assert payload["valid"] is True
    assert payload["signature_status"] == "VALID"
    assert payload["trusted_root_count"] == 1
    assert not (offline_root / "no-data").exists()
    assert not (offline_root / "missing-dir").exists()

    wrong_trust_dir = tmp_path / "wrong-trust-dir"
    wrong_trust_dir.mkdir()
    shutil.copy(wrong_cert_path, wrong_trust_dir / "wrong.pem")
    untrusted_env = dict(env)
    untrusted_env["BIOSECLAB_GATE_TRUST_DIR"] = str(wrong_trust_dir)
    untrusted = run_cli(
        "report",
        "verify-bundle",
        str(output),
        "--trust",
        str(wrong_cert_path),
        environment=untrusted_env,
    )
    assert untrusted.returncode == 1
    payload = json.loads(untrusted.stdout)
    assert payload["valid"] is False
    assert payload["signature_status"] == "INVALID"

    unsigned_bundle = tmp_path / "unsigned-bundle"
    reporting.export_bundle(
        BundleRequest(report_kind="sentinel", report_id=seeded.ids["sentinel"]),
        output_directory=unsigned_bundle,
    )
    unsigned_env = dict(env)
    unsigned_env["BIOSECLAB_GATE_TRUST_DIR"] = str(offline_root / "no-trust")
    unsigned = run_cli("report", "verify-bundle", str(unsigned_bundle), environment=unsigned_env)
    assert unsigned.returncode == 0, unsigned.stderr
    assert json.loads(unsigned.stdout)["signature_status"] == "NOT_SIGNED"

    explicit_trust = run_cli(
        "report",
        "verify-bundle",
        str(output),
        "--trust",
        str(cert_path),
        environment=unsigned_env,
    )
    assert explicit_trust.returncode == 0, explicit_trust.stderr
    explicit_payload = json.loads(explicit_trust.stdout)
    assert explicit_payload["valid"] is True
    assert explicit_payload["signature_status"] == "VALID"

    fail_bundle = tmp_path / "fail-bundle"
    reporting.export_bundle(
        BundleRequest(report_kind="sentinel", report_id=seeded.ids["sentinel"]),
        output_directory=fail_bundle,
    )
    broken = fail_bundle / "reports" / "sentinel.report.json"
    broken.chmod(0o600)
    broken.write_text(broken.read_text(encoding="utf-8") + " ", encoding="utf-8")
    failed = run_cli("report", "verify-bundle", str(fail_bundle))
    assert failed.returncode == 1
    assert json.loads(failed.stdout)["valid"] is False


# ------------------------------------------------------------------ standards


def test_standard_adapters_map_semantics_and_respect_scope(stack: Stack) -> None:
    seeded = _seed(stack)
    workflow_envelope = stack.reporting.build_envelope("workflow", seeded.ids["workflow"])
    sentinel_envelope = stack.reporting.build_envelope("sentinel", seeded.ids["sentinel"])
    gate_envelope = stack.reporting.build_envelope("gate", seeded.ids["gate"])

    cyclonedx = build_cyclonedx_sbom(workflow_envelope)
    assert cyclonedx.standard == "cyclonedx-1.5"
    assert cyclonedx.path == STANDARD_FILES["cyclonedx"][1]
    bom = json.loads(cyclonedx.to_json_bytes())
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.5"
    assert bom["metadata"]["component"]["name"]
    assert bom["metadata"]["tools"]["components"][0]["name"] == "BioSecLab"
    names = {component["name"] for component in bom["components"]}
    assert "synthetic_aligner" in names
    assert any(component.get("version") == "1.0.0" for component in bom["components"])
    assert "not a complete software inventory" in cyclonedx.semantics_note.lower()

    spdx = build_spdx_sbom(workflow_envelope)
    assert spdx.standard == "spdx-2.3"
    document = json.loads(spdx.to_json_bytes())
    assert document["spdxVersion"] == "SPDX-2.3"
    package_names = {package["name"] for package in document["packages"]}
    assert "synthetic_aligner" in package_names
    assert document["relationships"]
    assert "not a licence or vulnerability" in spdx.semantics_note.lower()

    ro_crate = build_ro_crate(workflow_envelope)
    assert ro_crate.standard == "ro-crate-1.1"
    crate = json.loads(ro_crate.to_json_bytes())
    assert "ro/crate/1.1" in json.dumps(crate["@context"])
    graph = crate["@graph"]
    assert isinstance(graph, list) and graph
    assert any(entity.get("@type") == "Dataset" for entity in graph)
    assert any(entity.get("@type") == "CreateAction" for entity in graph)
    file_entities = [entity for entity in graph if entity.get("@type") == "File"]
    assert file_entities
    file_digests = {entity.get("sha256") for entity in file_entities}
    assert file_digests & set(workflow_envelope.metadata.artifact_digests)
    assert "subset" in ro_crate.semantics_note.lower()

    in_toto = build_in_toto_statement(workflow_envelope)
    assert in_toto.standard == "in-toto-statement-v1"
    statement = json.loads(in_toto.to_json_bytes())
    assert statement["_type"] == "https://in-toto.io/Statement/v1"
    assert statement["predicateType"].startswith("https://bioseclab.local/attestation/")
    subjects = statement["subject"]
    assert subjects
    assert any(
        subject["digest"].get("sha256") in workflow_envelope.metadata.artifact_digests
        for subject in subjects
    )
    assert statement["predicate"]["payload_digest"] == workflow_envelope.payload_digest

    sarif_artifact = build_sarif(sentinel_envelope)
    assert sarif_artifact.standard == "sarif-2.1.0"
    sarif = json.loads(sarif_artifact.to_json_bytes())
    assert sarif["version"] == "2.1.0"
    assert "sarif-2.1.0" in sarif["$schema"]
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "BioSecLab"
    finding_codes = {
        finding.get("code")
        for finding in sentinel_envelope.payload.get("findings", [])
        if isinstance(finding, dict)
    }
    rule_ids = {result["ruleId"] for result in run["results"]}
    assert rule_ids <= {str(code) for code in finding_codes if code}
    assert len(sarif_artifact.to_json_bytes()) == len(
        build_sarif(sentinel_envelope).to_json_bytes()
    )
    assert build_sarif(sentinel_envelope).to_json_bytes() == sarif_artifact.to_json_bytes()

    gate_sarif = build_sarif(gate_envelope)
    assert json.loads(gate_sarif.to_json_bytes())["version"] == "2.1.0"

    assert stack.reporting.adapt("workflow", seeded.ids["workflow"], "cyclonedx").standard == (
        "cyclonedx-1.5"
    )
    assert stack.reporting.adapt("workflow", seeded.ids["workflow"], "in-toto").path == (
        "standards/attestation.intoto.json"
    )

    with pytest.raises(ReportingError) as invalid_standard:
        stack.reporting.adapt("workflow", seeded.ids["workflow"], "pdf")
    assert invalid_standard.value.code == "STANDARD_INVALID"
    for kind, report_id, standard in [
        ("sentinel", seeded.ids["sentinel"], "cyclonedx"),
        ("chaos", seeded.ids["chaos"], "ro-crate"),
        ("workflow", seeded.ids["workflow"], "sarif"),
        ("parser_comparison", seeded.ids["parser_comparison"], "spdx"),
    ]:
        with pytest.raises(ReportingError) as unsupported:
            stack.reporting.adapt(kind, report_id, standard)
        assert unsupported.value.code == "STANDARD_UNSUPPORTED"


def test_workflow_bundle_includes_all_compatible_standards(stack: Stack, tmp_path: Path) -> None:
    seeded = _seed(stack)
    output = tmp_path / "workflow-standards"
    result = stack.reporting.export_bundle(
        BundleRequest(
            report_kind="workflow",
            report_id=seeded.ids["workflow"],
            standards=["cyclonedx", "spdx", "ro-crate"],
        ),
        output_directory=output,
    )
    paths = {entry.path for entry in result.standards}
    assert paths == {
        "standards/attestation.intoto.json",
        "standards/sbom.cdx.json",
        "standards/sbom.spdx.json",
        "standards/provenance.ro-crate.json",
    }
    files = _bundle_files(output)
    assert paths <= files
    verify = verify_evidence_bundle(output)
    assert verify.valid is True
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    assert {entry["standard"] for entry in manifest["standards"]} == {
        "in-toto-statement-v1",
        "cyclonedx-1.5",
        "spdx-2.3",
        "ro-crate-1.1",
    }


def test_build_standard_dispatches_and_rejects_unknown(stack: Stack) -> None:
    seeded = _seed(stack)
    envelope = stack.reporting.build_envelope("sentinel", seeded.ids["sentinel"])
    artifact = build_standard(envelope, "in-toto")
    assert artifact.standard == "in-toto-statement-v1"
    with pytest.raises(ReportingError):
        build_standard(envelope, "unknown")


# ------------------------------------------------------------------ redaction


def test_redaction_policy_configuration_and_text_rules(settings: Settings) -> None:
    redactor = build_redactor(settings)
    assert redactor.policy_summary() == {
        "policy_version": "1.0",
        "secrets": True,
        "sample_ids": True,
        "sensitive_metadata": True,
        "host_paths": True,
        "environment": True,
        "custom_pattern_count": 0,
    }
    text = (
        "sample SYN-4242 path /home/alice/private/reads.fastq "
        "DB_PASSWORD=hunter2 token=abc123 API_KEY=xyz789"
    )
    redacted_text = redactor.redact_text(text)
    assert "SYN-4242" not in redacted_text
    assert "/home/alice/private" not in redacted_text
    assert "hunter2" not in redacted_text
    assert "abc123" not in redacted_text
    assert "xyz789" not in redacted_text
    assert REDACTED_SAMPLE_ID in redacted_text
    assert REDACTED_HOST_PATH in redacted_text

    mapping = {
        "sample_id": "SYN-4242",
        "clinical_metadata": {"diagnosis": "synthetic"},
        "host_path": "/home/alice/lab/run",
        "environment": {"HOME": "/home/alice"},
        "name": "kept",
        "API_TOKEN": "secret-token-value",
        "note": "sample SYN-9999 at /tmp/work/file.txt HOME=/home/alice",
    }
    redacted = redactor.redact_mapping(mapping)
    assert redacted["sample_id"] == REDACTED_SAMPLE_ID
    assert redacted["clinical_metadata"] == REDACTED_SENSITIVE
    assert redacted["host_path"] == REDACTED_HOST_PATH
    assert redacted["environment"] == REDACTED_ENV
    assert redacted["name"] == "kept"
    assert redacted["API_TOKEN"] == REDACTED
    assert "SYN-9999" not in redacted["note"]
    assert "/tmp/work" not in redacted["note"]
    assert "HOME=[REDACTED" in redacted["note"]

    disabled = settings.model_copy(
        update={
            "redaction_sample_ids": False,
            "redaction_sensitive_metadata": False,
            "redaction_host_paths": False,
            "redaction_environment": False,
        }
    )
    minimal = build_redactor(disabled)
    assert minimal.policy_summary()["sample_ids"] is False
    assert minimal.policy_summary()["host_paths"] is False
    minimal_mapping = minimal.redact_mapping(mapping)
    assert minimal_mapping["sample_id"] == "SYN-4242"
    assert minimal_mapping["clinical_metadata"] == {"diagnosis": "synthetic"}
    assert minimal_mapping["host_path"] == "/home/alice/lab/run"
    assert minimal_mapping["environment"] == {"HOME": "/home/alice"}
    assert minimal_mapping["API_TOKEN"] == REDACTED
    # The note still has its secret-like assignment removed, but sample IDs and host paths stay.
    assert "SYN-9999" in minimal_mapping["note"]
    assert "/tmp/work/file.txt" in minimal_mapping["note"]

    custom = settings.model_copy(update={"redaction_extra_patterns": "PATTERN-[0-9]{4}\n\n"})
    custom_redactor = build_redactor(custom)
    assert custom_redactor.custom_pattern_count == 1
    assert custom_redactor.policy_summary()["custom_pattern_count"] == 1
    assert "PATTERN-1234" not in custom_redactor.redact_text("value PATTERN-1234 end")
    assert REDACTED in custom_redactor.redact_text("value PATTERN-1234 end")
    with pytest.raises(ValidationError):
        Settings(_env_file=None, redaction_extra_patterns="([invalid")

    default = SecretRedactor()
    assert default.policy == RedactionPolicy()
    assert default.redact_text("SYN-4242 /home/alice/x") == "SYN-4242 /home/alice/x"
    assert default.redact_text("password=hunter2") == f"password={REDACTED}"


def _write_sensitive_workflow_copy(tmp_path: Path) -> Path:
    target = tmp_path / "wf-with-sensitive-log"
    shutil.copytree(WORKFLOW_COMPLETE, target)
    log_path = target / ".nextflow.log"
    marker = (
        "WARN sample SYN-4242 sample_id=SYN-4242 file /home/alice/private/run.txt "
        "DB_PASSWORD=hunter2-secret HOST_SECRET=leak-me CORP-1234"
    )
    original = log_path.read_text(encoding="utf-8")
    log_path.write_text(marker + "\n" + original, encoding="utf-8")
    return target


def test_redaction_applies_to_logs_json_html_manifests_and_bundle(
    stack: Stack, tmp_path: Path
) -> None:
    sensitive_markers = [
        "SYN-4242",
        "/home/alice/private",
        "hunter2-secret",
        "leak-me",
        "CORP-1234",
    ]
    configured = stack.settings.model_copy(update={"redaction_extra_patterns": "CORP-[0-9]{4}"})
    redactor = build_redactor(configured)
    workflow_copy = _write_sensitive_workflow_copy(tmp_path)
    workflow = WorkflowAssuranceService(
        stack.session_factory, audit=stack.audit, settings=configured, redactor=redactor
    )
    reporting = stack.reporting_with(redactor=redactor, workflow=workflow)
    imported = workflow.import_run(workflow_copy, platform="nextflow")
    assert "SYN-4242" not in imported.model_dump_json()
    assert "/home/alice/private" not in imported.model_dump_json()
    assert "hunter2-secret" not in imported.model_dump_json()
    workflow_id = imported.workflow_run.workflow_run_id

    envelope = reporting.build_envelope("workflow", workflow_id)
    envelope_json = reporting.render_json(envelope)
    envelope_html = reporting.render_html(envelope)
    for marker in sensitive_markers:
        assert marker not in envelope_json
        assert marker not in envelope_html
    assert REDACTED_SAMPLE_ID in envelope_json
    assert REDACTED_HOST_PATH in envelope_json
    assert envelope.metadata.redaction.custom_pattern_count == 1
    assert envelope.metadata.redaction.sample_ids is True

    output = tmp_path / "redacted-bundle"
    result = reporting.export_bundle(
        BundleRequest(
            report_kind="workflow",
            report_id=workflow_id,
            standards=["cyclonedx", "spdx", "ro-crate"],
        ),
        output_directory=output,
    )
    assert result.redaction.sample_ids is True
    assert result.redaction.custom_pattern_count == 1
    text_suffixes = {".json", ".html", ".txt", ".md"}
    scanned = 0
    for path in output.rglob("*"):
        if path.is_file() and path.suffix in text_suffixes:
            scanned += 1
            content = path.read_text(encoding="utf-8")
            for marker in sensitive_markers:
                assert marker not in content, f"{marker} leaked in {path.name}"
    assert scanned >= 7
    verification = verify_evidence_bundle(output)
    assert verification.valid is True


def test_gate_export_manifest_uses_configurable_redaction(
    stack: Stack, tmp_path: Path, settings: Settings
) -> None:
    cert_path, key_path = _make_certificate(tmp_path, "gate-signer")
    configured = settings.model_copy(
        update={
            "gate_signing_certificate_path": cert_path,
            "gate_signing_private_key_path": key_path,
        }
    )
    redactor = build_redactor(configured)
    gate = GateService(
        stack.session_factory,
        store=stack.store,
        audit=stack.audit,
        intake=stack.intake,
        settings=configured,
        sentinel=stack.sentinel,
        workflow=stack.workflow,
        redactor=redactor,
    )
    intake = gate.intake_file(VALID_FASTQ, run_sentinel=True)
    evaluation = gate.evaluate(intake.gate_id)
    assert evaluation.outcome.value in {"PASS", "WARNING"}
    gate.approve(intake.gate_id, approver="Dr. Redaction Reviewer", rationale="Synthetic check.")
    record = gate.export_artifact(
        intake.gate_id,
        destination="synthetic-transfer",
        purpose="Redaction test",
        exported_by="tester",
        export_context={
            "sample_id": "SYN-7777",
            "host_path": "/home/alice/lab/run",
            "environment": {"DB_PASSWORD": "gate-env-secret"},
            "clinical_metadata": {"diagnosis": "synthetic"},
        },
    )
    bundle = gate.get_export_directory(record.export_id)
    manifest_text = (bundle / "manifest.json").read_text(encoding="utf-8")
    for marker in ["SYN-7777", "/home/alice/lab/run", "gate-env-secret", "diagnosis"]:
        assert marker not in manifest_text
    assert REDACTED_SAMPLE_ID in manifest_text
    assert REDACTED_HOST_PATH in manifest_text
    assert REDACTED_SENSITIVE in manifest_text
    verification = gate.verify_export(bundle, trust_paths=[cert_path])
    assert verification.valid is True, (verification.reasons, verification.checks)


# ------------------------------------------------------------------ schemas and examples


def test_schema_files_match_models_and_examples_validate_without_bioseclab() -> None:
    documents = report_schema_documents()
    expected_files = {
        "report-envelope.v1.json",
        "report-bundle-request.v1.json",
        "report-bundle-export-result.v1.json",
        "evidence-bundle-manifest.v1.json",
        "evidence-bundle-verification.v1.json",
        "sentinel-report.v1.json",
        "parser-comparison.v1.json",
        "workflow-assurance-report.v1.json",
        "chaos-experiment-report.v1.json",
        "gate-evaluation-report.v1.json",
    }
    assert set(documents) == expected_files
    committed = {path.name for path in (ROOT / "schemas" / "v1").glob("*.json")}
    assert committed == expected_files
    for filename, document in documents.items():
        serialized = serialize_schema(document)
        on_disk = (ROOT / "schemas" / "v1" / filename).read_text(encoding="utf-8")
        assert on_disk == serialized, f"committed schema {filename} is stale"
        assert document["$schema"].startswith("https://json-schema.org/draft/2020-12/schema")
        assert document["properties"]
        assert document["required"]

    examples = ROOT / "examples" / "reports"
    bundle = examples / "example-bundle"
    envelope = ReportEnvelope.model_validate(
        json.loads((bundle / "reports" / "workflow.report.json").read_text(encoding="utf-8"))
    )
    assert envelope.report_kind == "workflow"
    assert envelope.payload_digest == _canonical_sha256(envelope.payload)
    _assert_metadata_complete(envelope)
    manifest = EvidenceBundleManifest.model_validate(
        json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    )
    assert manifest.bundle_type == "bioseclab.evidence_bundle"
    assert manifest.signatures.signed is False
    for entry in manifest.files:
        data = (bundle / entry.path).read_bytes()
        assert hashlib.sha256(data).hexdigest() == entry.sha256
        assert len(data) == entry.size_bytes
    report_entry = manifest.reports[0]
    assert report_entry.json_path == "reports/workflow.report.json"
    assert (
        report_entry.json_sha256
        == hashlib.sha256((bundle / report_entry.json_path).read_bytes()).hexdigest()
    )
    assert report_entry.html_path == "reports/workflow.report.html"
    assert report_entry.payload_digest == envelope.payload_digest
    sarif = json.loads((examples / "sarif.example.json").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "BioSecLab"
    assert (examples / "validate_examples.py").is_file()
    assert (examples / "README.md").is_file()

    verification = verify_evidence_bundle(bundle)
    assert verification.valid is True

    completed = subprocess.run(
        [sys.executable, "-I", str(examples / "validate_examples.py")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert completed.returncode == 0, completed.stderr
    output = json.loads(completed.stdout)
    assert output["ok"] is True
    assert output["bioseclab_imports"] == 0
    assert output["schemas_checked"] == len(expected_files)


# ------------------------------------------------------------------ API and CLI


def test_reporting_api_routes(settings: Settings, tmp_path: Path) -> None:
    local_settings = settings.model_copy(
        update={"labrange_fixture_dir": FIXTURES, "report_bundle_dir": tmp_path / "api-bundles"}
    )
    app = create_app(local_settings)
    with TestClient(app) as client:
        info = client.get("/api/v1/reports/info")
        assert info.status_code == 200, info.text
        info_payload = info.json()
        assert info_payload["report_kinds"]
        assert info_payload["template_version"] == REPORT_TEMPLATE_VERSION
        assert info_payload["standards"]

        schemas = client.get("/api/v1/reports/schemas")
        assert schemas.status_code == 200
        assert "report-envelope.v1.json" in schemas.json()["schemas"]
        envelope_schema = client.get("/api/v1/reports/schemas/report-envelope.v1.json")
        assert envelope_schema.status_code == 200
        assert envelope_schema.json()["$schema"].startswith("https://json-schema.org")
        assert client.get("/api/v1/reports/schemas/unknown.json").status_code == 404

        imported = client.post(
            "/api/v1/workflows/import",
            json={
                "path": str(WORKFLOW_RUN),
                "platform": "nextflow",
                "context": {"api_key": "REPORT_API_SECRET"},
            },
        )
        assert imported.status_code == 200, imported.text
        assert "REPORT_API_SECRET" not in imported.text
        workflow_id = imported.json()["workflow_run"]["workflow_run_id"]

        envelope_response = client.get(f"/api/v1/reports/workflow/{workflow_id}")
        assert envelope_response.status_code == 200, envelope_response.text
        envelope = ReportEnvelope.model_validate(envelope_response.json())
        _assert_metadata_complete(envelope)
        assert envelope.report_id == workflow_id
        html_response = client.get(f"/api/v1/reports/workflow/{workflow_id}/html")
        assert html_response.status_code == 200
        assert html_response.headers["content-security-policy"]
        assert "default-src 'none'" in html_response.headers["content-security-policy"]
        assert html_response.headers["x-content-type-options"] == "nosniff"
        assert "<html" in html_response.text.lower()
        assert workflow_id in html_response.text

        unknown_report = client.get("/api/v1/reports/workflow/does-not-exist")
        assert unknown_report.status_code in {400, 404}
        invalid_kind = client.get(f"/api/v1/reports/bogus/{workflow_id}")
        assert invalid_kind.status_code == 400
        assert invalid_kind.json()["error"]["code"] == "REPORT_KIND_INVALID"

        created = client.post(
            "/api/v1/reports/bundles",
            json={
                "report_kind": "workflow",
                "report_id": workflow_id,
                "standards": ["cyclonedx", "in-toto"],
                "include_html": True,
            },
        )
        assert created.status_code == 200, created.text
        bundle = created.json()
        assert bundle["signed"] is False
        assert bundle["export_verification_passed"] is True
        assert bundle["bundle_schema_version"] == "1.0"
        assert {entry["path"] for entry in bundle["standards"]} == {
            "standards/attestation.intoto.json",
            "standards/sbom.cdx.json",
        }
        assert bundle["files_count"] == 6
        bundle_id = bundle["bundle_id"]
        manifest = client.get(f"/api/v1/reports/bundles/{bundle_id}/manifest")
        assert manifest.status_code == 200, manifest.text
        assert manifest.json()["bundle_id"] == bundle_id
        assert manifest.json()["reports"][0]["report_id"] == workflow_id
        verified = client.get(f"/api/v1/reports/bundles/{bundle_id}/verify")
        assert verified.status_code == 200, verified.text
        assert verified.json()["valid"] is True
        assert verified.json()["signature_status"] == "NOT_SIGNED"
        assert client.get("/api/v1/reports/bundles/missing/verify").status_code in {400, 404}
        assert client.get("/api/v1/reports/bundles/missing/manifest").status_code in {400, 404}

        artifact_required = client.post(
            "/api/v1/reports/bundles",
            json={
                "report_kind": "workflow",
                "report_id": workflow_id,
                "include_artifact": True,
            },
        )
        assert artifact_required.status_code == 400
        assert artifact_required.json()["error"]["code"] == "BUNDLE_ARTIFACT_UNAVAILABLE"
        unsupported = client.post(
            "/api/v1/reports/bundles",
            json={
                "report_kind": "workflow",
                "report_id": workflow_id,
                "standards": ["sarif"],
            },
        )
        assert unsupported.status_code == 400
        assert unsupported.json()["error"]["code"] == "STANDARD_UNSUPPORTED"


def test_reporting_cli_bundle_adapt_schemas_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / "cli-data"
    monkeypatch.setenv("BIOSECLAB_DATA_DIR", str(data_dir))
    monkeypatch.setenv("BIOSECLAB_DATABASE_URL", f"sqlite:///{data_dir / 'cli.sqlite3'}")
    monkeypatch.setenv("BIOSECLAB_FRONTEND_DIST_DIR", str(tmp_path / "no-frontend"))
    monkeypatch.setenv("BIOSECLAB_AUTO_MIGRATE", "true")
    monkeypatch.setenv("BIOSECLAB_EXECUTION_ALLOWED_EXECUTABLES", "")
    monkeypatch.setenv("BIOSECLAB_LABRANGE_FIXTURE_DIR", str(FIXTURES))
    monkeypatch.setenv("BIOSECLAB_REDACTION_EXTRA_PATTERNS", "CUSTOM-[0-9]{4}")
    monkeypatch.setenv("BIOSECLAB_GATE_SIGNING_CERTIFICATE_PATH", "")
    monkeypatch.setenv("BIOSECLAB_GATE_SIGNING_PRIVATE_KEY_PATH", "")
    monkeypatch.setenv("BIOSECLAB_GATE_TRUST_DIR", str(tmp_path / "trust"))
    runner = CliRunner()

    imported = runner.invoke(
        cli_app,
        [
            "workflow",
            "import",
            str(WORKFLOW_RUN),
            "--platform",
            "nextflow",
            "--context",
            "api_key=CLI_REPORT_SECRET",
        ],
    )
    assert imported.exit_code == 0, imported.output
    assert "CLI_REPORT_SECRET" not in imported.stdout
    workflow_id = json.loads(imported.stdout)["workflow_run"]["workflow_run_id"]

    html_output = tmp_path / "workflow.html"
    exported_html = runner.invoke(
        cli_app,
        [
            "report",
            "export",
            "--kind",
            "workflow",
            "--id",
            workflow_id,
            "--format",
            "html",
            "--output",
            str(html_output),
        ],
    )
    assert exported_html.exit_code == 0, exported_html.output
    html_text = html_output.read_text(encoding="utf-8")
    assert "<html" in html_text.lower()
    assert "Content-Security-Policy" in html_text
    assert workflow_id in html_text

    bundle_dir = tmp_path / "cli-bundle"
    bundled = runner.invoke(
        cli_app,
        [
            "report",
            "bundle",
            "--kind",
            "workflow",
            "--id",
            workflow_id,
            "--output",
            str(bundle_dir),
            "--standard",
            "cyclonedx",
            "--standard",
            "spdx",
            "--no-html",
        ],
    )
    assert bundled.exit_code == 0, bundled.output
    bundle_payload = json.loads(bundled.stdout)
    assert bundle_payload["signed"] is False
    assert bundle_payload["redaction"]["custom_pattern_count"] == 1
    assert "reports/workflow.report.html" not in _bundle_files(bundle_dir)
    assert "reports/workflow.report.json" in _bundle_files(bundle_dir)

    verified = runner.invoke(cli_app, ["report", "verify-bundle", str(bundle_dir)])
    assert verified.exit_code == 0, verified.output
    verification = json.loads(verified.stdout)
    assert verification["valid"] is True
    assert verification["signature_status"] == "NOT_SIGNED"

    adapted_path = tmp_path / "sbom.cdx.json"
    adapted = runner.invoke(
        cli_app,
        [
            "report",
            "adapt",
            "--kind",
            "workflow",
            "--id",
            workflow_id,
            "--standard",
            "cyclonedx",
            "--output",
            str(adapted_path),
        ],
    )
    assert adapted.exit_code == 0, adapted.output
    assert "not a complete software inventory" in adapted.stdout.lower()
    bom = json.loads(adapted_path.read_text(encoding="utf-8"))
    assert bom["bomFormat"] == "CycloneDX"

    adapted_unsupported = runner.invoke(
        cli_app,
        [
            "report",
            "adapt",
            "--kind",
            "workflow",
            "--id",
            workflow_id,
            "--standard",
            "sarif",
            "--output",
            str(tmp_path / "unsupported.sarif"),
        ],
    )
    assert adapted_unsupported.exit_code == 1
    assert "STANDARD_UNSUPPORTED" in adapted_unsupported.output

    bad_standard = runner.invoke(
        cli_app,
        [
            "report",
            "adapt",
            "--kind",
            "workflow",
            "--id",
            workflow_id,
            "--standard",
            "pdf",
            "--output",
            str(tmp_path / "bad.pdf"),
        ],
    )
    assert bad_standard.exit_code == 2
    assert "STANDARD_INVALID" in bad_standard.output

    artifact_bundle = runner.invoke(
        cli_app,
        [
            "report",
            "bundle",
            "--kind",
            "workflow",
            "--id",
            workflow_id,
            "--output",
            str(tmp_path / "workflow-artifact-bundle"),
            "--include-artifact",
        ],
    )
    assert artifact_bundle.exit_code == 1
    assert "BUNDLE_ARTIFACT_UNAVAILABLE" in artifact_bundle.output

    schema_dir = tmp_path / "schema-output"
    schemas = runner.invoke(cli_app, ["report", "schemas", "--output-dir", str(schema_dir)])
    assert schemas.exit_code == 0, schemas.output
    schema_payload = json.loads(schemas.stdout)
    assert schema_payload["schema_version"] == "v1"
    assert "report-envelope.v1.json" in schema_payload["files"]
    assert (schema_dir / "v1" / "report-envelope.v1.json").is_file()

    tampered_dir = tmp_path / "cli-tampered"
    shutil.copytree(bundle_dir, tampered_dir)
    report_file = tampered_dir / "reports" / "workflow.report.json"
    report_file.chmod(stat.S_IRUSR | stat.S_IWUSR)
    report_file.write_text(report_file.read_text(encoding="utf-8") + " ", encoding="utf-8")
    failed = runner.invoke(cli_app, ["report", "verify-bundle", str(tampered_dir)])
    assert failed.exit_code == 1
    assert json.loads(failed.stdout)["valid"] is False

    with pytest.raises(ValidationError):
        Settings(_env_file=None, redaction_extra_patterns="([invalid")
