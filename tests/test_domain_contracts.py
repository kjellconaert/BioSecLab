from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from bioseclab.domain import (
    SCHEMA_VERSION,
    AnalysisRun,
    Artifact,
    AuditAction,
    AuditEvent,
    EvidenceRecord,
    Experiment,
    Finding,
    Job,
    JobError,
    JobState,
    PluginCapability,
    PluginDescriptor,
    PluginExecution,
    PluginExecutionKind,
    PluginPermission,
    PluginProvenance,
    PluginTrustLevel,
    PolicyDecision,
    PolicyOutcome,
    ProvenanceEdge,
    ProvenanceNodeType,
    ResourceBudget,
    ResultState,
    Severity,
    WorkflowPlatform,
    WorkflowRun,
    cas_storage_key,
    new_id,
    replace_model,
)
from bioseclab.domain.models import utc_now

SHA = "a" * 64
NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def make_budget() -> ResourceBudget:
    return ResourceBudget(
        timeout_seconds=30,
        cpu_count=1,
        memory_mb=256,
        pids_limit=32,
        max_output_bytes=4096,
    )


def test_result_states_are_standardised() -> None:
    assert [state.value for state in ResultState] == [
        "PASS",
        "WARNING",
        "FAIL",
        "ERROR",
        "NOT_RUN",
        "NEEDS_REVIEW",
    ]
    assert SCHEMA_VERSION == "1.0"


def test_artifact_accepts_digest_derived_key_and_rejects_traversal() -> None:
    artifact = Artifact(
        artifact_id=new_id(),
        sha256=SHA,
        size_bytes=12,
        original_filename="../weird name.bin",
        storage_key=cas_storage_key(SHA),
        created_at=NOW,
    )
    assert artifact.storage_namespace.value == "quarantine"
    assert artifact.schema_version == "1.0"
    with pytest.raises(ValidationError):
        Artifact(
            artifact_id=new_id(),
            sha256=SHA,
            size_bytes=1,
            storage_key="../escape",
            created_at=NOW,
        )
    with pytest.raises(ValidationError):
        Artifact(artifact_id=new_id(), sha256="xyz", size_bytes=1, storage_key="a", created_at=NOW)


def test_artifact_is_frozen_and_rejects_unknown_fields() -> None:
    artifact = Artifact(
        artifact_id="a1", sha256=SHA, size_bytes=1, storage_key="sha256/aa/x", created_at=NOW
    )
    with pytest.raises(ValidationError):
        artifact.size_bytes = 2  # type: ignore[misc]
    with pytest.raises(ValidationError):
        Artifact(
            artifact_id="a1",
            sha256=SHA,
            size_bytes=1,
            storage_key="sha256/aa/x",
            created_at=NOW,
            unexpected=True,  # type: ignore[call-arg]
        )


def test_job_lifecycle_validation() -> None:
    job = Job(job_id="j1", job_type="demo", created_at=NOW, updated_at=NOW)
    assert job.state == JobState.QUEUED
    running = replace_model(job, state=JobState.RUNNING, started_at=NOW)
    assert running.started_at == NOW
    with pytest.raises(ValidationError):
        replace_model(job, state=JobState.RUNNING)
    with pytest.raises(ValidationError):
        replace_model(
            running,
            state=JobState.FAILED,
            finished_at=NOW + timedelta(seconds=1),
        )
    failed = replace_model(
        running,
        state=JobState.FAILED,
        finished_at=NOW + timedelta(seconds=1),
        error=JobError(code="JOB_FAILED", message="boom"),
    )
    assert failed.error is not None
    with pytest.raises(ValidationError):
        replace_model(job, state=JobState.CANCELLED)  # terminal requires finished_at
    cancelled = replace_model(job, state=JobState.CANCELLED, finished_at=NOW + timedelta(seconds=1))
    assert cancelled.started_at is None
    with pytest.raises(ValidationError):
        replace_model(job, progress=101)
    with pytest.raises(ValidationError):
        Job(
            job_id="j2",
            job_type="demo",
            created_at=NOW.replace(tzinfo=None),  # type: ignore[arg-type]
            updated_at=NOW,
        )


def test_other_contracts_validate() -> None:
    run = AnalysisRun(
        analysis_run_id="r1",
        artifact_ids=["a1"],
        analysis_type="sentinel",
        result_state=ResultState.NOT_RUN,
        started_at=NOW,
    )
    assert run.schema_version == "1.0"
    with pytest.raises(ValidationError):
        AnalysisRun(
            analysis_run_id="r1",
            artifact_ids=[],
            analysis_type="sentinel",
            started_at=NOW,
        )

    finding = Finding(
        finding_id="f1",
        artifact_sha256=SHA,
        code="TOOL_TIMEOUT",
        severity=Severity.HIGH,
        status=ResultState.ERROR,
        message="Tool timed out",
        created_at=NOW,
    )
    assert finding.code == "TOOL_TIMEOUT"
    with pytest.raises(ValidationError):
        Finding(
            finding_id="f2",
            code="lowercase_code",
            severity=Severity.LOW,
            status=ResultState.WARNING,
            message="bad",
            created_at=NOW,
        )

    evidence = EvidenceRecord(
        evidence_id="e1",
        artifact_sha256=SHA,
        check_name="tool.version",
        tool_name="example",
        tool_version="1.0.0",
        result_state=ResultState.PASS,
        created_at=NOW,
    )
    assert evidence.evidence_refs == []
    with pytest.raises(ValidationError):
        EvidenceRecord(
            evidence_id="e2",
            check_name="missing.identity",
            result_state=ResultState.ERROR,
            created_at=NOW,
        )
    with pytest.raises(ValidationError):
        EvidenceRecord(
            evidence_id="e3",
            check_name="missing.version",
            tool_name="example",
            result_state=ResultState.PASS,
            created_at=NOW,
        )

    workflow = WorkflowRun(
        workflow_run_id="w1",
        platform=WorkflowPlatform.NEXTFLOW,
        imported_at=NOW,
        missing_fields=["source_revision"],
    )
    assert workflow.platform.value == "nextflow"
    edge = ProvenanceEdge(
        edge_id="p1",
        workflow_run_id="w1",
        source_type=ProvenanceNodeType.ARTIFACT,
        source_id=SHA,
        target_type=ProvenanceNodeType.TASK,
        target_id="task-1",
        relation="consumed_by",
        created_at=NOW,
    )
    assert edge.relation == "consumed_by"

    decision = PolicyDecision(
        decision_id="d1",
        artifact_sha256=SHA,
        policy_id="default",
        policy_version="1.0",
        outcome=PolicyOutcome.NEEDS_REVIEW,
        decided_at=NOW,
    )
    assert decision.approver is None
    with pytest.raises(ValidationError):
        PolicyDecision(
            decision_id="d2",
            artifact_sha256=SHA,
            policy_id="default",
            policy_version="1.0",
            outcome=PolicyOutcome.PASS,
            decided_at=NOW,
            approved_at=NOW + timedelta(seconds=1),
        )

    experiment = Experiment(
        experiment_id="x1",
        scenario_id="missing-input",
        scenario_version="1.0",
        seed=42,
        target_description="synthetic toy pipeline",
        resource_budget=make_budget(),
        created_at=NOW,
    )
    assert experiment.result_state == ResultState.NOT_RUN

    event = AuditEvent(
        audit_event_id="au1",
        action=AuditAction.ARTIFACT_INTAKE,
        actor="tester",
        occurred_at=NOW,
        details={"count": 1},
    )
    assert event.action == AuditAction.ARTIFACT_INTAKE
    with pytest.raises(ValidationError):
        AuditEvent(
            audit_event_id="au2",
            action=AuditAction.ANALYSIS,
            actor="",
            occurred_at=utc_now(),
        )


def test_plugin_descriptor_validation() -> None:
    descriptor = PluginDescriptor(
        plugin_id="example-validator",
        version="1.0.0",
        contract_version="1.0",
        capabilities=[PluginCapability.VALIDATOR],
        supported_formats=["FASTQ"],
        input_schema="example.input/1.0",
        output_schema="example.output/1.0",
        execution=PluginExecution(kind=PluginExecutionKind.BUILTIN),
        permissions=[PluginPermission.FILESYSTEM_READ],
        network_required=False,
        resource_limits=make_budget(),
        trust_level=PluginTrustLevel.BUILTIN,
        provenance=PluginProvenance(source_repository="builtin:bioseclab", release_id="0.1.0"),
    )
    assert descriptor.trust_level == PluginTrustLevel.BUILTIN
    with pytest.raises(ValidationError):
        PluginExecution(kind=PluginExecutionKind.EXECUTABLE, executable="python -c bad; rm")
    with pytest.raises(ValidationError):
        PluginExecution(
            kind=PluginExecutionKind.CONTAINER,
            container_image="quay.io/org/tool:latest",
            container_digest=SHA,
        )
    with pytest.raises(ValidationError):
        PluginExecution(
            kind=PluginExecutionKind.CONTAINER,
            container_image="quay.io/org/tool",
        )
    with pytest.raises(ValidationError):
        PluginDescriptor(
            **{**descriptor.model_dump(), "unexpected": True}  # type: ignore[arg-type]
        )
