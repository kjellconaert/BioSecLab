from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker
from typer.testing import CliRunner

from bioseclab.api import create_app
from bioseclab.cli import app as cli_app
from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import (
    AuditAction,
    EvidenceRecord,
    GateApprovalAction,
    GateState,
    ResultState,
    new_id,
    utc_now,
)
from bioseclab.errors import NotFoundError
from bioseclab.modules.gate import (
    GatePolicyError,
    GateService,
    GateStateError,
    PolicyRegistry,
    PolicyRuleConfig,
    builtin_default_policy,
    evaluate_policy,
    verify_export_bundle,
)
from bioseclab.modules.gate.models import ApprovalValidation
from bioseclab.modules.gate.policies import GatePolicy
from bioseclab.modules.sentinel import ArtifactIntakeService, ArtifactStore, SentinelService
from bioseclab.modules.workflow_assurance import WorkflowAssuranceService
from bioseclab.persistence.database import session_scope
from bioseclab.persistence.models import ArtifactRow
from bioseclab.persistence.repositories import AuditEventRepository, EvidenceRecordRepository
from support import resolve_openssl_or_skip

SENTINEL_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "sentinel"
WORKFLOW_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "workflow"
VALID_FASTQ = SENTINEL_FIXTURES / "valid.fastq"
VALID_VCF = SENTINEL_FIXTURES / "valid.vcf"


def _openssl() -> str:
    return resolve_openssl_or_skip()


def _make_certificate(directory: Path, name: str = "signer") -> tuple[Path, Path]:
    executable = _openssl()
    directory.mkdir(parents=True, exist_ok=True)
    key_path = directory / f"{name}-key.pem"
    cert_path = directory / f"{name}-cert.pem"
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
            f"/CN=BioSecLab Test {name}",
        ],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    return cert_path, key_path


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def signing_material(tmp_path: Path) -> tuple[Path, Path, Path]:
    _openssl()
    cert_path, key_path = _make_certificate(tmp_path / "signing")
    trust_dir = tmp_path / "trust"
    trust_dir.mkdir()
    shutil.copy(cert_path, trust_dir / "signer.pem")
    return cert_path, key_path, trust_dir


@pytest.fixture
def signing_settings(settings: Settings, signing_material: tuple[Path, Path, Path]) -> Settings:
    cert_path, key_path, trust_dir = signing_material
    return settings.model_copy(
        update={
            "gate_signing_certificate_path": cert_path,
            "gate_signing_private_key_path": key_path,
            "gate_trust_dir": trust_dir,
        }
    )


def _build_gate_service(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService | None,
    workflow_service: WorkflowAssuranceService | None,
    redactor: SecretRedactor,
) -> GateService:
    return GateService(
        session_factory,
        store=artifact_store,
        audit=audit_service,
        intake=intake_service,
        settings=settings,
        sentinel=sentinel_service,
        workflow=workflow_service,
        redactor=redactor,
    )


@pytest.fixture
def gate_service(
    signing_settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
    settings: Settings,
    redactor: SecretRedactor,
) -> GateService:
    workflow = WorkflowAssuranceService(
        session_factory, audit=audit_service, settings=settings, redactor=redactor
    )
    return _build_gate_service(
        signing_settings,
        session_factory,
        artifact_store,
        audit_service,
        intake_service,
        sentinel_service,
        workflow,
        redactor,
    )


def _approved_gate(
    gate_service: GateService,
    path: Path = VALID_FASTQ,
    *,
    policy_ref: str | None = None,
):
    gate = gate_service.intake_file(path, policy_ref=policy_ref)
    evaluation = gate_service.evaluate(gate.gate_id, policy_ref=policy_ref)
    approved = gate_service.approve(
        gate.gate_id, approver="Dr. Reviewer", rationale="Synthetic test approval."
    )
    return approved, evaluation


def test_gate_intake_policy_evaluation_decision_and_audit(
    gate_service: GateService,
    session_factory: sessionmaker[Session],
) -> None:
    gate = gate_service.intake_file(
        VALID_FASTQ,
        import_context={"purpose": "synthetic", "token": "IMPORT_SECRET_XYZ"},
        actor="gate-test",
    )
    assert gate.state == GateState.QUARANTINED
    assert gate.checks_completed_at is not None
    assert gate.policy_id == "bioseclab-default"
    assert gate.policy_version == "1.0.0"
    assert gate.import_context["context"]["token"] == "[REDACTED]"
    assert "IMPORT_SECRET_XYZ" not in gate.model_dump_json()
    artifact = gate_service.get_artifact(gate.artifact_id)
    assert artifact.storage_namespace.value == "quarantine"

    evaluation = gate_service.evaluate(gate.gate_id, actor="gate-test")
    assert evaluation.gate.state == GateState.EVALUATED
    assert evaluation.outcome.value in ("PASS", "WARNING")
    assert evaluation.decision.policy_id == "bioseclab-default"
    assert evaluation.decision.policy_version == "1.0.0"
    assert len(evaluation.evidence_digest) == 64
    assert evaluation.evidence
    assert any(record.plugin_id == "bioseclab.sentinel" for record in evaluation.evidence)
    gate_evidence = [
        record for record in evaluation.evidence if record.plugin_id == "bioseclab.gate"
    ]
    assert gate_evidence
    assert any(
        record.check_name == "gate.policy.evaluation"
        and record.result_state
        == (ResultState.PASS if evaluation.outcome.value == "PASS" else ResultState.WARNING)
        for record in gate_evidence
    )
    mandatory = [
        result
        for result in evaluation.rule_results
        if result.rule_id == "sentinel-identification-mandatory"
    ]
    assert mandatory and mandatory[0].satisfied is True
    assert evaluation.rule_results

    with pytest.raises(GateStateError):
        gate_service.export_artifact(
            gate.gate_id, destination="archive", purpose="test", exported_by="gate-test"
        )

    approval_report = gate_service.approve(
        gate.gate_id, approver="Dr. Reviewer", rationale="Checks verified by reviewer."
    )
    assert approval_report.gate.state == GateState.APPROVED
    assert approval_report.approval.action == GateApprovalAction.APPROVE
    assert approval_report.approval.status.value == "ACTIVE"
    assert approval_report.approval.approver == "Dr. Reviewer"
    assert approval_report.approval.evidence_digest == evaluation.evidence_digest
    assert approval_report.approval.policy_outcome == evaluation.outcome
    assert approval_report.artifact.storage_namespace.value == "approved"
    assert gate_service.get_artifact(gate.artifact_id).storage_namespace.value == "approved"
    validation = gate_service.check_approval(gate.gate_id)
    assert isinstance(validation, ApprovalValidation)
    assert validation.valid is True
    assert validation.reasons == []
    assert validation.approval is not None
    assert validation.approval.approval_id == approval_report.approval.approval_id

    with pytest.raises(GateStateError):
        gate_service.evaluate(gate.gate_id)
    with pytest.raises(GateStateError):
        gate_service.decide(gate.gate_id, action="APPROVE", approver="Second Reviewer")

    with session_scope(session_factory) as session:
        events = AuditEventRepository(session).list_events(limit=50)
    actions = [event.action for event in events]
    assert AuditAction.ARTIFACT_INTAKE in actions
    assert AuditAction.ANALYSIS in actions
    assert AuditAction.POLICY_EVALUATION in actions
    assert AuditAction.APPROVAL in actions
    decision_event = next(
        event for event in events if event.action == AuditAction.POLICY_EVALUATION
    )
    assert decision_event.details["outcome"] == evaluation.outcome.value
    approval_event = next(event for event in events if event.action == AuditAction.APPROVAL)
    assert approval_event.details["action"] == "APPROVE"
    assert approval_event.details["evidence_digest"] == evaluation.evidence_digest


def test_mandatory_missing_or_errored_checks_never_satisfy_a_rule(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
    redactor: SecretRedactor,
    tmp_path: Path,
) -> None:
    policy_dir = tmp_path / "gate-policies"
    policy_dir.mkdir()
    missing_policy = {
        "policy_schema_version": "1.0",
        "policy_id": "strict-test",
        "version": "2.0.0",
        "rules": [
            {
                "rule_id": "requires-missing-check",
                "kind": "evidence_required",
                "plugin_ids": ["bioseclab.sentinel"],
                "check_name_patterns": ["does.not.exist"],
                "mandatory": True,
                "outcome": "NEEDS_REVIEW",
                "on_missing": "PASS",
            }
        ],
    }
    error_policy = {
        "policy_schema_version": "1.0",
        "policy_id": "error-test",
        "version": "1.0.0",
        "rules": [
            {
                "rule_id": "requires-error-check",
                "kind": "evidence_required",
                "plugin_ids": ["test.plugin"],
                "check_name_patterns": ["test.error"],
                "mandatory": True,
                "outcome": "NEEDS_REVIEW",
                "on_error": "PASS",
                "on_missing": "PASS",
            }
        ],
    }
    (policy_dir / "policies.json").write_text(
        json.dumps({"policies": [missing_policy, error_policy]}), encoding="utf-8"
    )
    local_settings = settings.model_copy(update={"gate_policy_dir": policy_dir})
    gate = _build_gate_service(
        local_settings,
        session_factory,
        artifact_store,
        audit_service,
        intake_service,
        sentinel_service,
        None,
        redactor,
    )
    policies = gate.list_policies()
    assert any(
        policy.policy_id == "strict-test"
        and policy.version == "2.0.0"
        and policy.source == "directory"
        for policy in policies
    )
    assert any(policy.source == "builtin" for policy in policies)
    registry = PolicyRegistry(policy_dir)
    resolved, source = registry.resolve("strict-test")
    assert resolved.version == "2.0.0" and source == "directory"
    with pytest.raises(GatePolicyError):
        registry.resolve("strict-test@9.9.9")

    intake = gate.intake_file(VALID_FASTQ, policy_ref="strict-test@2.0.0", run_sentinel=False)
    evaluation = gate.evaluate(intake.gate_id)
    assert evaluation.outcome.value == "NEEDS_REVIEW"
    result = evaluation.rule_results[0]
    assert result.rule_id == "requires-missing-check"
    assert result.satisfied is False
    assert result.condition == "missing"
    assert result.outcome.value == "NEEDS_REVIEW"
    with pytest.raises(GateStateError) as exc_info:
        gate.approve(intake.gate_id, approver="Dr. Reviewer")
    assert exc_info.value.code == "POLICY_OUTCOME_BLOCKS_APPROVAL"
    rejected = gate.reject(intake.gate_id, approver="Dr. Reviewer", rationale="Missing check.")
    assert rejected.gate.state == GateState.REJECTED
    with pytest.raises(GateStateError):
        gate.export_artifact(
            intake.gate_id, destination="archive", purpose="test", exported_by="tester"
        )

    artifact = gate.get_artifact(intake.artifact_id)
    error_evidence = EvidenceRecord(
        evidence_id=new_id(),
        artifact_sha256=artifact.sha256,
        check_name="test.error",
        plugin_id="test.plugin",
        plugin_version="0.1.0",
        result_state=ResultState.ERROR,
        summary="Synthetic mandatory check error.",
        created_at=utc_now(),
    )
    with session_scope(session_factory) as session:
        EvidenceRecordRepository(session).add(error_evidence)
    second = gate.intake_file(VALID_FASTQ, policy_ref="error-test@1.0.0", run_sentinel=False)
    second_eval = gate.evaluate(second.gate_id)
    assert second_eval.outcome.value == "NEEDS_REVIEW"
    error_result = second_eval.rule_results[0]
    assert error_result.satisfied is False
    assert error_result.condition == "error"
    assert error_result.outcome.value == "NEEDS_REVIEW"


def test_policy_precedence_and_findings_rules() -> None:
    from bioseclab.domain import Finding, FindingCategory, PolicyOutcome, Severity

    now = utc_now()
    evidence = [
        EvidenceRecord(
            evidence_id="evidence-pass",
            artifact_sha256="a" * 64,
            check_name="sentinel.identification",
            plugin_id="bioseclab.sentinel",
            plugin_version="0.1.0",
            result_state=ResultState.PASS,
            created_at=now,
        )
    ]
    warning = Finding(
        finding_id="finding-warning",
        artifact_sha256="a" * 64,
        code="FORMAT_WARNING",
        category=FindingCategory.FORMAT_VALIDITY,
        severity=Severity.LOW,
        status=ResultState.WARNING,
        message="Warning finding.",
        created_at=now,
    )
    failure = Finding(
        finding_id="finding-failure",
        artifact_sha256="a" * 64,
        code="FORMAT_INVALID",
        category=FindingCategory.FORMAT_VALIDITY,
        severity=Severity.HIGH,
        status=ResultState.FAIL,
        message="Failure finding.",
        evidence_refs=["evidence-pass"],
        created_at=now,
    )
    policy = GatePolicy(
        policy_id="unit-policy",
        version="1.0.0",
        rules=[
            PolicyRuleConfig(
                rule_id="requirement",
                kind="evidence_required",
                plugin_ids=["bioseclab.sentinel"],
                check_name_patterns=["sentinel.identification"],
                mandatory=True,
                outcome=PolicyOutcome.NEEDS_REVIEW,
            ),
            PolicyRuleConfig(
                rule_id="warnings",
                kind="findings_match",
                match_states=[ResultState.WARNING],
                outcome=PolicyOutcome.WARNING,
            ),
            PolicyRuleConfig(
                rule_id="failures",
                kind="findings_match",
                match_states=[ResultState.FAIL],
                outcome=PolicyOutcome.REJECT,
            ),
        ],
    )
    outcome, results, rationale, refs, _decided_at = evaluate_policy(
        policy, evidence=evidence, findings=[]
    )
    assert outcome == PolicyOutcome.PASS
    assert all(result.satisfied for result in results)
    assert "unit-policy@1.0.0" in rationale
    assert refs == ["evidence-pass"]

    outcome_warn, _, _, _, _ = evaluate_policy(policy, evidence=evidence, findings=[warning])
    assert outcome_warn == PolicyOutcome.WARNING
    outcome_fail, _, _, _, _ = evaluate_policy(
        policy, evidence=evidence, findings=[warning, failure]
    )
    assert outcome_fail == PolicyOutcome.REJECT

    missing_outcome, missing_results, _, _, _ = evaluate_policy(policy, evidence=[], findings=[])
    assert missing_outcome == PolicyOutcome.NEEDS_REVIEW
    assert missing_results[0].satisfied is False
    assert missing_results[0].condition == "missing"

    default_policy = builtin_default_policy()
    assert default_policy.policy_id == "bioseclab-default"
    assert default_policy.version == "1.0.0"
    assert default_policy.fingerprint == builtin_default_policy().fingerprint


def test_approval_invalidated_when_artifact_bytes_change(
    gate_service: GateService,
    artifact_store: ArtifactStore,
    session_factory: sessionmaker[Session],
) -> None:
    approved, _evaluation = _approved_gate(gate_service)
    artifact = approved.artifact
    assert gate_service.check_approval(approved.gate.gate_id).valid is True

    tampered_path = artifact_store.approved_path(artifact.sha256)
    tampered_path.chmod(0o600)
    tampered_path.write_bytes(b"tampered-after-approval")
    validation = gate_service.check_approval(approved.gate.gate_id)
    assert validation.valid is False
    assert validation.gate is not None and validation.gate.state == GateState.INVALIDATED
    assert validation.approval is not None
    assert validation.approval.status.value == "INVALIDATED"
    assert validation.approval.invalidated_at is not None
    assert any("digest" in reason.lower() for reason in validation.reasons)
    with pytest.raises(GateStateError) as exc_info:
        gate_service.export_artifact(
            approved.gate.gate_id,
            destination="collaborator",
            purpose="analysis",
            exported_by="tester",
        )
    assert exc_info.value.code == "APPROVAL_INVALID"
    with session_scope(session_factory) as session:
        events = AuditEventRepository(session).list_events(limit=50)
    assert any(
        event.action == AuditAction.APPROVAL and event.details.get("event") == "invalidated"
        for event in events
    )


def test_approval_invalidated_when_artifact_record_digest_changes(
    gate_service: GateService,
    session_factory: sessionmaker[Session],
) -> None:
    approved, _evaluation = _approved_gate(gate_service)
    with session_scope(session_factory) as session:
        row = session.get(ArtifactRow, approved.artifact.artifact_id)
        assert row is not None
        row.sha256 = "f" * 64
    validation = gate_service.check_approval(approved.gate.gate_id)
    assert validation.valid is False
    assert any("artifact record digest changed" in reason.lower() for reason in validation.reasons)
    assert validation.gate is not None and validation.gate.state == GateState.INVALIDATED


def test_approval_invalidated_when_evidence_changes_after_approval(
    gate_service: GateService,
    sentinel_service: SentinelService,
) -> None:
    approved, _evaluation = _approved_gate(gate_service)
    assert gate_service.check_approval(approved.gate.gate_id).valid is True
    sentinel_service.run_analysis(approved.artifact.artifact_id, actor="second-analysis")
    validation = gate_service.check_approval(approved.gate.gate_id)
    assert validation.valid is False
    assert any("evidence or findings changed" in reason.lower() for reason in validation.reasons)
    assert validation.gate is not None and validation.gate.state == GateState.INVALIDATED


def test_approval_invalidated_when_policy_content_changes_same_version(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    intake_service: ArtifactIntakeService,
    sentinel_service: SentinelService,
    redactor: SecretRedactor,
    tmp_path: Path,
) -> None:
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir()
    policy_path = policy_dir / "custom.json"
    policy_payload = {
        "policy_schema_version": "1.0",
        "policy_id": "custom-policy",
        "version": "1.0.0",
        "description": "v1 content",
        "rules": [
            {
                "rule_id": "identify",
                "kind": "evidence_required",
                "plugin_ids": ["bioseclab.sentinel"],
                "check_name_patterns": ["sentinel.identification"],
                "allowed_states": ["PASS"],
                "mandatory": True,
                "outcome": "NEEDS_REVIEW",
            }
        ],
    }
    policy_path.write_text(json.dumps(policy_payload), encoding="utf-8")
    local_settings = settings.model_copy(update={"gate_policy_dir": policy_dir})
    gate = _build_gate_service(
        local_settings,
        session_factory,
        artifact_store,
        audit_service,
        intake_service,
        sentinel_service,
        None,
        redactor,
    )
    approved, _ = _approved_gate(gate, policy_ref="custom-policy@1.0.0")
    assert gate.check_approval(approved.gate.gate_id).valid is True
    policy_payload["description"] = "changed content without version bump"
    policy_path.write_text(json.dumps(policy_payload), encoding="utf-8")
    validation = gate.check_approval(approved.gate.gate_id)
    assert validation.valid is False
    assert any("policy content changed" in reason.lower() for reason in validation.reasons)
    assert validation.gate is not None and validation.gate.state == GateState.INVALIDATED


def test_export_manifest_signing_offline_verification_and_no_key_exposure(
    gate_service: GateService,
    signing_material: tuple[Path, Path, Path],
    signing_settings: Settings,
    session_factory: sessionmaker[Session],
    tmp_path: Path,
) -> None:
    cert_path, key_path, trust_dir = signing_material
    gate = gate_service.intake_file(
        VALID_FASTQ,
        import_context={"purpose": "export-test", "api_key": "IMPORT_SECRET_456"},
    )
    evaluation = gate_service.evaluate(gate.gate_id)
    assert evaluation.outcome.value in ("PASS", "WARNING")
    approved = gate_service.approve(gate.gate_id, approver="Dr. Approver")
    assert approved.gate.state == GateState.APPROVED

    record = gate_service.export_artifact(
        gate.gate_id,
        destination="Airgapped collaborator USB",
        purpose="Secondary analysis",
        exported_by="Dr. Exporter",
        export_context={"channel": "sneakernet", "token": "EXPORT_SECRET_789"},
    )
    bundle = gate_service.get_export_directory(record.export_id)
    assert record.export_id == record.storage_key
    assert record.artifact_sha256 == approved.artifact.sha256
    assert record.approval_id == approved.approval.approval_id
    assert record.tool_name == "openssl"
    assert "OpenSSL" in record.tool_version
    assert record.signature_algorithm.startswith("CMS/")
    assert record.destination == "Airgapped collaborator USB"
    assert record.purpose == "Secondary analysis"
    assert record.exported_by == "Dr. Exporter"
    assert gate_service.get_gate(gate.gate_id).state == GateState.EXPORTED
    assert gate_service.list_exports(gate.gate_id) == [record]
    assert gate_service.get_export(record.export_id) == record
    assert gate_service.verify_export(bundle).valid is True

    expected_paths = {
        "payload/valid.fastq",
        "manifest.json",
        "manifest.sig.pem",
        "in-toto-statement.json",
        "in-toto-statement.sig.pem",
        "signer-cert.pem",
    }
    actual_paths = {
        path.relative_to(bundle).as_posix() for path in bundle.rglob("*") if path.is_file()
    }
    assert actual_paths == expected_paths
    assert {item.path for item in record.included_files} == expected_paths
    for included in record.included_files:
        path = bundle / included.path
        assert path.is_file()
        assert _sha256_file(path) == included.sha256
        assert path.stat().st_size == included.size_bytes
    assert _sha256_file(bundle / "manifest.json") == record.manifest_sha256
    assert _sha256_file(bundle / "manifest.sig.pem") == record.signature_sha256
    assert _sha256_file(bundle / "in-toto-statement.json") == record.in_toto_statement_sha256
    assert _sha256_file(bundle / "in-toto-statement.sig.pem") == record.in_toto_signature_sha256
    assert _sha256_file(bundle / "signer-cert.pem") == record.signer_certificate_sha256
    assert (bundle / "manifest.sig.pem").read_text(encoding="utf-8").startswith("-----BEGIN")
    assert (
        (bundle / "in-toto-statement.sig.pem").read_text(encoding="utf-8").startswith("-----BEGIN")
    )

    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_schema_version"] == "1.0"
    assert manifest["artifact"]["artifact_id"] == approved.artifact.artifact_id
    assert manifest["artifact"]["name"] == "valid.fastq"
    assert manifest["artifact"]["sha256"] == approved.artifact.sha256
    assert manifest["artifact"]["size_bytes"] == approved.artifact.size_bytes
    assert manifest["detected_formats"] == ["FASTQ"]
    assert manifest["evidence_refs"] == evaluation.decision.evidence_refs
    assert manifest["evidence"]
    assert {"kind": "plugin", "identifier": "bioseclab.gate", "version": "0.1.0"} in (
        manifest["tool_plugin_versions"]
    )
    assert any(
        item["identifier"] == "bioseclab.sentinel" for item in manifest["tool_plugin_versions"]
    )
    assert manifest["timestamps"]["exported_at"]
    assert manifest["policy_version"] == "bioseclab-default@1.0.0"
    assert manifest["decision"]["outcome"] == approved.approval.policy_outcome.value
    assert manifest["decision"]["approver"] == "Dr. Approver"
    assert manifest["approver"] == "Dr. Approver"
    assert manifest["import_context"]["context"]["api_key"] == "[REDACTED]"
    assert manifest["export_context"]["destination"] == "Airgapped collaborator USB"
    assert manifest["export_context"]["context"]["token"] == "[REDACTED]"
    assert manifest["signer"]["certificate_sha256"] == record.signer_certificate_sha256
    assert "key" not in manifest["signer"]
    assert "private" not in json.dumps(manifest["signer"]).lower()
    assert "signature" in manifest["signature_statement"].lower()
    assert "does not prove" in manifest["signature_statement"]

    statement = json.loads((bundle / "in-toto-statement.json").read_text(encoding="utf-8"))
    assert statement["_type"] == "https://in-toto.io/Statement/v1"
    assert statement["subject"][0]["name"] == "valid.fastq"
    assert statement["subject"][0]["digest"]["sha256"] == approved.artifact.sha256
    assert statement["predicate"] == manifest

    verified = verify_export_bundle(bundle, trust_paths=[cert_path])
    assert verified.valid is True
    assert verified.reasons == []
    assert verified.checks["manifest_signature"] is True
    assert verified.checks["in_toto_signature"] is True
    assert verified.checks["artifact_payload"] is True
    assert verified.checks["in_toto_subject_matches_manifest"] is True
    assert verified.checks["in_toto_predicate_matches_manifest"] is True
    assert verified.artifact_sha256 == approved.artifact.sha256
    assert verified.manifest_sha256 == record.manifest_sha256
    assert verified.signature_sha256 == record.signature_sha256
    assert verified.signer_certificate_sha256 == record.signer_certificate_sha256
    assert verified.tool_name == "openssl"

    trusted_dir = verify_export_bundle(bundle, trust_dir=trust_dir)
    assert trusted_dir.valid is True
    assert trusted_dir.trust_root_count == 1
    no_trust = verify_export_bundle(bundle)
    assert no_trust.valid is False
    assert any("trust" in reason.lower() for reason in no_trust.reasons)
    wrong_cert, _wrong_key = _make_certificate(tmp_path / "wrong-signer", name="wrong")
    wrong_trust = verify_export_bundle(bundle, trust_paths=[wrong_cert])
    assert wrong_trust.valid is False
    assert wrong_trust.checks["manifest_signature"] is False

    payload_tampered = tmp_path / "bundle-payload-tampered"
    shutil.copytree(bundle, payload_tampered)
    payload_path = payload_tampered / "payload" / "valid.fastq"
    payload_path.chmod(0o600)
    payload_path.write_bytes(b"not-the-approved-bytes")
    tampered_report = verify_export_bundle(payload_tampered, trust_paths=[cert_path])
    assert tampered_report.valid is False
    assert tampered_report.checks["artifact_payload"] is False
    assert any("payload" in reason.lower() for reason in tampered_report.reasons)

    manifest_tampered = tmp_path / "bundle-manifest-tampered"
    shutil.copytree(bundle, manifest_tampered)
    manifest_path = manifest_tampered / "manifest.json"
    manifest_path.chmod(0o600)
    manifest_path.write_text(
        manifest_path.read_text(encoding="utf-8").replace("FASTQ", "FASTA"), encoding="utf-8"
    )
    manifest_report = verify_export_bundle(manifest_tampered, trust_paths=[cert_path])
    assert manifest_report.valid is False
    assert manifest_report.checks["manifest_signature"] is False

    statement_tampered = tmp_path / "bundle-statement-tampered"
    shutil.copytree(bundle, statement_tampered)
    statement_path = statement_tampered / "in-toto-statement.json"
    statement_path.chmod(0o600)
    statement_path.write_text(
        statement_path.read_text(encoding="utf-8").replace("valid.fastq", "other.fastq"),
        encoding="utf-8",
    )
    statement_report = verify_export_bundle(statement_tampered, trust_paths=[cert_path])
    assert statement_report.valid is False
    assert statement_report.checks["in_toto_signature"] is False

    key_text = key_path.read_text(encoding="utf-8")
    key_marker = "-----BEGIN " + "PRIVATE KEY-----"
    database_path = Path(signing_settings.database_url.removeprefix("sqlite:///"))
    database_bytes = database_path.read_bytes() if database_path.exists() else b""
    assert key_text.encode("utf-8") not in database_bytes
    assert b"BEGIN RSA PRIVATE KEY" not in database_bytes
    assert str(key_path) not in record.model_dump_json()
    assert str(key_path) not in json.dumps(manifest)
    assert str(key_path) not in database_bytes.decode("utf-8", errors="ignore")
    for path in bundle.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert key_marker.encode("utf-8") not in data
            assert key_text.encode("utf-8") not in data
            assert str(key_path).encode("utf-8") not in data

    with session_scope(session_factory) as session:
        events = AuditEventRepository(session).list_events(limit=50)
    signature_event = next(
        event for event in events if event.action == AuditAction.MANIFEST_SIGNATURE
    )
    export_event = next(event for event in events if event.action == AuditAction.EXPORT)
    assert signature_event.details["manifest_sha256"] == record.manifest_sha256
    assert signature_event.details["signer_certificate_sha256"] == record.signer_certificate_sha256
    assert export_event.details["included_files"] == [item.path for item in record.included_files]
    assert str(key_path) not in signature_event.model_dump_json()
    assert str(key_path) not in export_event.model_dump_json()
    assert "EXPORT_SECRET_789" not in record.model_dump_json()


def test_api_workflow_and_gate_flow(
    signing_settings: Settings,
    signing_material: tuple[Path, Path, Path],
) -> None:
    _cert_path, key_path, _trust_dir = signing_material
    app = create_app(signing_settings)
    with TestClient(app) as client:
        health = client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json()["plugins_loaded"] == 11

        workflow_response = client.post(
            "/api/v1/workflows/import",
            json={
                "path": str(WORKFLOW_FIXTURES / "nextflow_complete"),
                "context": {"api_token": "API_WORKFLOW_SECRET"},
            },
        )
        assert workflow_response.status_code == 200, workflow_response.text
        workflow_report = workflow_response.json()
        assert workflow_report["result_state"] == "PASS"
        assert workflow_report["reproducibility_status"] == "NOT_ASSESSED"
        workflow_run_id = workflow_report["workflow_run"]["workflow_run_id"]
        assert "API_WORKFLOW_SECRET" not in workflow_response.text
        provenance = client.get(f"/api/v1/workflows/{workflow_run_id}/provenance")
        assert provenance.status_code == 200
        graph = provenance.json()
        assert graph["nodes"] and graph["edges"]
        input_node = next(
            node["node_id"]
            for node in graph["nodes"]
            if node["node_type"] == "artifact" and "sha256:" in node["node_id"]
        )
        output_node = next(
            node["node_id"]
            for node in graph["nodes"]
            if node["node_type"] == "output" and "sha256:" in node["node_id"]
        )
        trace = client.get(
            f"/api/v1/workflows/{workflow_run_id}/trace",
            params={"start": input_node, "target": output_node},
        )
        assert trace.status_code == 200
        assert trace.json()["found"] is True

        policies = client.get("/api/v1/gate/policies")
        assert policies.status_code == 200
        assert any(
            policy["policy_id"] == "bioseclab-default"
            and policy["version"] == "1.0.0"
            and policy["source"] == "builtin"
            for policy in policies.json()
        )

        intake_response = client.post(
            "/api/v1/gate/intakes",
            json={
                "path": str(VALID_FASTQ),
                "import_context": {"purpose": "api-test", "token": "API_IMPORT_SECRET"},
            },
        )
        assert intake_response.status_code == 200, intake_response.text
        intake = intake_response.json()
        assert intake["state"] == "QUARANTINED"
        assert "API_IMPORT_SECRET" not in intake_response.text
        gate_id = intake["gate_id"]
        artifact = client.get(f"/api/v1/artifacts/{intake['artifact_id']}").json()
        assert artifact["storage_namespace"] == "quarantine"

        evaluation_response = client.post(
            f"/api/v1/gate/intakes/{gate_id}/evaluate", json={"actor": "api-test"}
        )
        assert evaluation_response.status_code == 200, evaluation_response.text
        evaluation = evaluation_response.json()
        assert evaluation["gate"]["state"] == "EVALUATED"
        assert evaluation["outcome"] in ("PASS", "WARNING")

        decision_response = client.post(
            f"/api/v1/gate/intakes/{gate_id}/decisions",
            json={
                "action": "APPROVE",
                "approver": "API Reviewer",
                "rationale": "API synthetic approval.",
                "actor": "api-test",
            },
        )
        assert decision_response.status_code == 200, decision_response.text
        decision = decision_response.json()
        assert decision["gate"]["state"] == "APPROVED"
        assert decision["artifact"]["storage_namespace"] == "approved"
        assert decision["approval"]["approver"] == "API Reviewer"

        approval_check = client.get(f"/api/v1/gate/intakes/{gate_id}/approval")
        assert approval_check.status_code == 200
        assert approval_check.json()["valid"] is True

        export_response = client.post(
            f"/api/v1/gate/intakes/{gate_id}/exports",
            json={
                "destination": "API collaborator",
                "purpose": "API export test",
                "exported_by": "api-operator",
                "export_context": {"channel": "offline", "api_key": "API_EXPORT_SECRET"},
            },
        )
        assert export_response.status_code == 200, export_response.text
        record = export_response.json()
        assert record["artifact_sha256"] == decision["artifact"]["sha256"]
        assert record["approval_id"] == decision["approval"]["approval_id"]
        assert "API_EXPORT_SECRET" not in export_response.text
        assert str(key_path) not in export_response.text
        assert len(record["included_files"]) == 6
        export_id = record["export_id"]

        manifest_response = client.get(f"/api/v1/gate/exports/{export_id}/manifest")
        assert manifest_response.status_code == 200
        manifest = manifest_response.json()
        assert manifest["artifact"]["sha256"] == record["artifact_sha256"]
        assert manifest["approver"] == "API Reviewer"
        assert manifest["export_context"]["context"]["api_key"] == "[REDACTED]"
        assert "API_EXPORT_SECRET" not in manifest_response.text
        assert str(key_path) not in manifest_response.text
        assert "PRIVATE KEY" not in manifest_response.text

        verify_response = client.get(f"/api/v1/gate/exports/{export_id}/verify")
        assert verify_response.status_code == 200
        verification = verify_response.json()
        assert verification["valid"] is True
        assert verification["checks"]["manifest_signature"] is True
        assert verification["checks"]["artifact_payload"] is True

        export_list = client.get(f"/api/v1/gate/intakes/{gate_id}/exports")
        assert export_list.status_code == 200
        assert export_list.json()[0]["export_id"] == export_id
        missing_gate = client.get("/api/v1/gate/intakes/does-not-exist")
        assert missing_gate.status_code == 404
        assert client.get("/api/v1/workflows/does-not-exist").status_code == 404


def test_cli_workflow_gate_and_offline_verify(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    signing_material: tuple[Path, Path, Path],
) -> None:
    cert_path, key_path, trust_dir = signing_material
    database_path = tmp_path / "cli.sqlite3"
    data_dir = tmp_path / "cli-data"
    monkeypatch.setenv("BIOSECLAB_DATABASE_URL", f"sqlite:///{database_path}")
    monkeypatch.setenv("BIOSECLAB_DATA_DIR", str(data_dir))
    monkeypatch.setenv("BIOSECLAB_FRONTEND_DIST_DIR", str(tmp_path / "no-frontend"))
    monkeypatch.setenv("BIOSECLAB_EXECUTION_ALLOWED_EXECUTABLES", "")
    monkeypatch.setenv("BIOSECLAB_AUTO_MIGRATE", "true")
    monkeypatch.setenv("BIOSECLAB_GATE_SIGNING_CERTIFICATE_PATH", str(cert_path))
    monkeypatch.setenv("BIOSECLAB_GATE_SIGNING_PRIVATE_KEY_PATH", str(key_path))
    monkeypatch.setenv("BIOSECLAB_GATE_TRUST_DIR", str(trust_dir))
    runner = CliRunner()

    workflow_result = runner.invoke(
        cli_app,
        [
            "workflow",
            "import",
            str(WORKFLOW_FIXTURES / "nextflow_complete"),
            "--context",
            "api_key=CLI_WORKFLOW_SECRET",
        ],
    )
    assert workflow_result.exit_code == 0, workflow_result.output
    workflow_report = json.loads(workflow_result.stdout)
    assert workflow_report["result_state"] == "PASS"
    assert "CLI_WORKFLOW_SECRET" not in workflow_result.stdout

    policies_result = runner.invoke(cli_app, ["gate", "policies"])
    assert policies_result.exit_code == 0, policies_result.output
    policies = json.loads(policies_result.stdout)
    assert any(policy["policy_id"] == "bioseclab-default" for policy in policies)

    intake_result = runner.invoke(
        cli_app,
        [
            "gate",
            "intake",
            str(VALID_FASTQ),
            "--context",
            "token=CLI_IMPORT_SECRET",
        ],
    )
    assert intake_result.exit_code == 0, intake_result.output
    intake = json.loads(intake_result.stdout)
    assert intake["state"] == "QUARANTINED"
    assert "CLI_IMPORT_SECRET" not in intake_result.stdout
    gate_id = intake["gate_id"]

    evaluate_result = runner.invoke(cli_app, ["gate", "evaluate", gate_id])
    assert evaluate_result.exit_code == 0, evaluate_result.output
    evaluation = json.loads(evaluate_result.stdout)
    assert evaluation["outcome"] in ("PASS", "WARNING")
    assert evaluation["gate"]["state"] == "EVALUATED"

    approve_result = runner.invoke(
        cli_app,
        [
            "gate",
            "approve",
            gate_id,
            "--approver",
            "CLI Reviewer",
            "--rationale",
            "CLI synthetic approval.",
        ],
    )
    assert approve_result.exit_code == 0, approve_result.output
    approval = json.loads(approve_result.stdout)
    assert approval["gate"]["state"] == "APPROVED"

    export_result = runner.invoke(
        cli_app,
        [
            "gate",
            "export",
            gate_id,
            "--destination",
            "CLI collaborator",
            "--purpose",
            "CLI export test",
            "--exported-by",
            "cli-operator",
            "--context",
            "api_key=CLI_EXPORT_SECRET",
        ],
    )
    assert export_result.exit_code == 0, export_result.output
    record = json.loads(export_result.stdout)
    assert "CLI_EXPORT_SECRET" not in export_result.stdout
    bundle_directory = Path(record["bundle_directory"])
    assert bundle_directory.is_dir()
    assert len(record["included_files"]) == 6

    manifest_result = runner.invoke(cli_app, ["gate", "manifest", record["export_id"]])
    assert manifest_result.exit_code == 0, manifest_result.output
    manifest = json.loads(manifest_result.stdout)
    assert manifest["artifact"]["sha256"] == record["artifact_sha256"]
    assert manifest["export_context"]["context"]["api_key"] == "[REDACTED]"
    assert str(key_path) not in manifest_result.stdout

    offline_database = tmp_path / "offline-verify-should-not-exist.sqlite3"
    monkeypatch.setenv("BIOSECLAB_DATABASE_URL", f"sqlite:///{offline_database}")
    monkeypatch.delenv("BIOSECLAB_GATE_SIGNING_CERTIFICATE_PATH", raising=False)
    monkeypatch.delenv("BIOSECLAB_GATE_SIGNING_PRIVATE_KEY_PATH", raising=False)
    verify_result = runner.invoke(
        cli_app,
        [
            "gate",
            "verify",
            str(bundle_directory),
            "--trust",
            str(cert_path),
        ],
    )
    assert verify_result.exit_code == 0, verify_result.output
    verification = json.loads(verify_result.stdout)
    assert verification["valid"] is True
    assert verification["checks"]["manifest_signature"] is True
    assert verification["checks"]["in_toto_signature"] is True
    assert not offline_database.exists()

    tampered_bundle = tmp_path / "cli-tampered-bundle"
    shutil.copytree(bundle_directory, tampered_bundle)
    tampered_payload = tampered_bundle / "payload" / "valid.fastq"
    tampered_payload.chmod(0o600)
    tampered_payload.write_bytes(b"tampered offline payload")
    bad_verify = runner.invoke(
        cli_app,
        ["gate", "verify", str(tampered_bundle), "--trust", str(cert_path)],
    )
    assert bad_verify.exit_code != 0
    bad_report = json.loads(bad_verify.stdout)
    assert bad_report["valid"] is False
    assert bad_report["checks"]["artifact_payload"] is False
    assert not offline_database.exists()


def test_capabilities_are_independently_usable(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    intake_service: ArtifactIntakeService,
    redactor: SecretRedactor,
) -> None:
    workflow = WorkflowAssuranceService(
        session_factory, audit=audit_service, settings=settings, redactor=redactor
    )
    workflow_report = workflow.import_run(
        Path(__file__).resolve().parent / "fixtures" / "workflow" / "missing_provenance"
    )
    assert workflow_report.workflow_run.platform.value == "nextflow"

    gate = _build_gate_service(
        settings,
        session_factory,
        artifact_store,
        audit_service,
        intake_service,
        None,
        None,
        redactor,
    )
    intake = gate.intake_file(VALID_FASTQ, run_sentinel=False)
    assert intake.state == GateState.QUARANTINED
    evaluation = gate.evaluate(intake.gate_id)
    assert evaluation.outcome.value == "NEEDS_REVIEW"
    assert any(
        result.rule_id == "sentinel-identification-mandatory"
        and result.satisfied is False
        and result.condition == "missing"
        for result in evaluation.rule_results
    )
    with pytest.raises(NotFoundError):
        gate.get_gate("missing-gate")
