"""Repositories mapping versioned domain contracts to SQLAlchemy rows."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from bioseclab.domain import (
    AnalysisRun,
    Artifact,
    AuditEvent,
    EvidenceRecord,
    Experiment,
    ExportIncludedFile,
    ExportRecord,
    Finding,
    GateApproval,
    GateIntake,
    Job,
    JobState,
    PolicyDecision,
    ProvenanceEdge,
    StorageNamespace,
    WorkflowRun,
    ensure_utc,
)
from bioseclab.errors import ConflictError, NotFoundError
from bioseclab.persistence.models import (
    AnalysisRunRow,
    ArtifactRow,
    AuditEventRow,
    EvidenceRecordRow,
    ExperimentRow,
    ExportRecordRow,
    FindingRow,
    GateApprovalRow,
    GateIntakeRow,
    JobRow,
    PolicyDecisionRow,
    ProvenanceEdgeRow,
    WorkflowRunRow,
)


def _utc(value: Any) -> Any:
    from datetime import datetime

    if isinstance(value, datetime):
        return ensure_utc(value)
    return value


def _job_from_row(row: JobRow) -> Job:
    return Job.model_validate(
        {
            "schema_version": row.schema_version,
            "job_id": row.job_id,
            "job_type": row.job_type,
            "state": row.state,
            "progress": row.progress,
            "parameters": row.parameters_json,
            "resource_budget": row.resource_budget_json,
            "created_at": _utc(row.created_at),
            "started_at": _utc(row.started_at),
            "finished_at": _utc(row.finished_at),
            "updated_at": _utc(row.updated_at),
            "cancel_requested": row.cancel_requested,
            "result": row.result_json,
            "error": row.error_json,
        }
    )


class JobRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, job: Job) -> Job:
        data = job.model_dump(mode="json")
        row = JobRow(
            job_id=job.job_id,
            schema_version=job.schema_version,
            job_type=job.job_type,
            state=job.state.value,
            progress=job.progress,
            parameters_json=data["parameters"],
            resource_budget_json=data["resource_budget"],
            cancel_requested=job.cancel_requested,
            result_json=data["result"],
            error_json=data["error"],
            created_at=job.created_at,
            started_at=job.started_at,
            finished_at=job.finished_at,
            updated_at=job.updated_at,
        )
        self._session.add(row)
        self._session.flush()
        return _job_from_row(row)

    def get(self, job_id: str) -> Job | None:
        row = self._session.get(JobRow, job_id)
        return _job_from_row(row) if row is not None else None

    def list(
        self, *, state: JobState | None = None, limit: int = 100, offset: int = 0
    ) -> list[Job]:
        stmt = select(JobRow)
        if state is not None:
            stmt = stmt.where(JobRow.state == state.value)
        stmt = (
            stmt.order_by(JobRow.created_at, JobRow.job_id)
            .offset(max(0, offset))
            .limit(max(1, limit))
        )
        return [_job_from_row(row) for row in self._session.scalars(stmt)]

    def update(self, job: Job) -> Job:
        row = self._session.get(JobRow, job.job_id)
        if row is None:
            raise NotFoundError(f"Job '{job.job_id}' was not found.")
        data = job.model_dump(mode="json")
        row.state = job.state.value
        row.progress = job.progress
        row.parameters_json = data["parameters"]
        row.resource_budget_json = data["resource_budget"]
        row.cancel_requested = job.cancel_requested
        row.result_json = data["result"]
        row.error_json = data["error"]
        row.started_at = job.started_at
        row.finished_at = job.finished_at
        row.updated_at = job.updated_at
        self._session.flush()
        return _job_from_row(row)


class ArtifactRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, artifact: Artifact) -> Artifact:
        row = ArtifactRow(
            artifact_id=artifact.artifact_id,
            schema_version=artifact.schema_version,
            sha256=artifact.sha256,
            size_bytes=artifact.size_bytes,
            original_filename=artifact.original_filename,
            detected_type=artifact.detected_type,
            storage_namespace=artifact.storage_namespace.value,
            storage_key=artifact.storage_key,
            created_at=artifact.created_at,
            metadata_json=artifact.model_dump(mode="json")["metadata"],
        )
        self._session.add(row)
        self._session.flush()
        return self._from_row(row)

    def get(self, artifact_id: str) -> Artifact | None:
        row = self._session.get(ArtifactRow, artifact_id)
        return self._from_row(row) if row is not None else None

    def update_detected_type(self, artifact_id: str, detected_type: str | None) -> Artifact:
        row = self._session.get(ArtifactRow, artifact_id)
        if row is None:
            raise NotFoundError(f"Artifact '{artifact_id}' was not found.")
        row.detected_type = detected_type
        self._session.flush()
        return self._from_row(row)

    def update_storage_namespace(
        self, artifact_id: str, namespace: StorageNamespace, storage_key: str
    ) -> Artifact:
        row = self._session.get(ArtifactRow, artifact_id)
        if row is None:
            raise NotFoundError(f"Artifact '{artifact_id}' was not found.")
        row.storage_namespace = namespace.value
        row.storage_key = storage_key
        self._session.flush()
        return self._from_row(row)

    def get_by_sha256(self, sha256: str) -> Artifact | None:
        stmt = (
            select(ArtifactRow)
            .where(ArtifactRow.sha256 == sha256)
            .order_by(ArtifactRow.created_at, ArtifactRow.artifact_id)
            .limit(1)
        )
        row = self._session.scalars(stmt).first()
        return self._from_row(row) if row is not None else None

    def list(self, *, limit: int = 100, offset: int = 0) -> list[Artifact]:
        stmt = (
            select(ArtifactRow)
            .order_by(ArtifactRow.created_at, ArtifactRow.artifact_id)
            .offset(max(0, offset))
            .limit(max(1, limit))
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    @staticmethod
    def _from_row(row: ArtifactRow) -> Artifact:
        return Artifact.model_validate(
            {
                "schema_version": row.schema_version,
                "artifact_id": row.artifact_id,
                "sha256": row.sha256,
                "size_bytes": row.size_bytes,
                "original_filename": row.original_filename,
                "detected_type": row.detected_type,
                "storage_namespace": row.storage_namespace,
                "storage_key": row.storage_key,
                "created_at": _utc(row.created_at),
                "metadata": row.metadata_json,
            }
        )


class AnalysisRunRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, run: AnalysisRun) -> AnalysisRun:
        data = run.model_dump(mode="json")
        row = AnalysisRunRow(
            analysis_run_id=run.analysis_run_id,
            schema_version=run.schema_version,
            artifact_ids_json=data["artifact_ids"],
            job_id=run.job_id,
            analysis_type=run.analysis_type,
            check_names_json=run.check_names,
            result_state=run.result_state.value,
            started_at=run.started_at,
            completed_at=run.completed_at,
            evidence_refs_json=run.evidence_refs,
            summary=run.summary,
        )
        self._session.add(row)
        self._session.flush()
        return self._from_row(row)

    def get(self, analysis_run_id: str) -> AnalysisRun | None:
        row = self._session.get(AnalysisRunRow, analysis_run_id)
        return self._from_row(row) if row is not None else None

    def list(self, *, limit: int = 100, offset: int = 0) -> list[AnalysisRun]:
        stmt = (
            select(AnalysisRunRow)
            .order_by(AnalysisRunRow.started_at, AnalysisRunRow.analysis_run_id)
            .offset(max(0, offset))
            .limit(max(1, limit))
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    @staticmethod
    def _from_row(row: AnalysisRunRow) -> AnalysisRun:
        return AnalysisRun.model_validate(
            {
                "schema_version": row.schema_version,
                "analysis_run_id": row.analysis_run_id,
                "artifact_ids": row.artifact_ids_json,
                "job_id": row.job_id,
                "analysis_type": row.analysis_type,
                "check_names": row.check_names_json,
                "result_state": row.result_state,
                "started_at": _utc(row.started_at),
                "completed_at": _utc(row.completed_at),
                "evidence_refs": row.evidence_refs_json,
                "summary": row.summary,
            }
        )


class FindingRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, finding: Finding) -> Finding:
        row = FindingRow(
            finding_id=finding.finding_id,
            schema_version=finding.schema_version,
            analysis_run_id=finding.analysis_run_id,
            artifact_sha256=finding.artifact_sha256,
            code=finding.code,
            category=finding.category.value,
            severity=finding.severity.value,
            status=finding.status.value,
            message=finding.message,
            explanation=finding.explanation,
            evidence_refs_json=finding.evidence_refs,
            limitations_json=finding.limitations,
            created_at=finding.created_at,
        )
        self._session.add(row)
        self._session.flush()
        return self._from_row(row)

    def get(self, finding_id: str) -> Finding | None:
        row = self._session.get(FindingRow, finding_id)
        return self._from_row(row) if row is not None else None

    def list_by_analysis(self, analysis_run_id: str) -> list[Finding]:
        stmt = (
            select(FindingRow)
            .where(FindingRow.analysis_run_id == analysis_run_id)
            .order_by(FindingRow.created_at, FindingRow.finding_id)
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    def list_by_artifact_sha256(self, artifact_sha256: str, *, limit: int = 1000) -> list[Finding]:
        stmt = (
            select(FindingRow)
            .where(FindingRow.artifact_sha256 == artifact_sha256)
            .order_by(FindingRow.created_at, FindingRow.finding_id)
            .limit(limit)
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    def list_all(self, *, limit: int = 10000, offset: int = 0) -> list[Finding]:
        stmt = (
            select(FindingRow)
            .order_by(FindingRow.created_at, FindingRow.finding_id)
            .offset(max(0, offset))
            .limit(max(1, limit))
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    @staticmethod
    def _from_row(row: FindingRow) -> Finding:
        return Finding.model_validate(
            {
                "schema_version": row.schema_version,
                "finding_id": row.finding_id,
                "analysis_run_id": row.analysis_run_id,
                "artifact_sha256": row.artifact_sha256,
                "code": row.code,
                "category": row.category,
                "severity": row.severity,
                "status": row.status,
                "message": row.message,
                "explanation": row.explanation,
                "evidence_refs": row.evidence_refs_json,
                "limitations": row.limitations_json,
                "created_at": _utc(row.created_at),
            }
        )


class WorkflowRunRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, run: WorkflowRun) -> WorkflowRun:
        data = run.model_dump(mode="json")
        row = WorkflowRunRow(
            workflow_run_id=run.workflow_run_id,
            schema_version=run.schema_version,
            platform=run.platform.value,
            workflow_name=run.workflow_name,
            source_revision=run.source_revision,
            config_fingerprint=run.config_fingerprint,
            parameter_fingerprint=run.parameter_fingerprint,
            exit_status=run.exit_status,
            started_at=run.started_at,
            completed_at=run.completed_at,
            imported_at=run.imported_at,
            input_artifact_digests_json=data["input_artifact_digests"],
            output_artifact_digests_json=data["output_artifact_digests"],
            missing_fields_json=data["missing_fields"],
            metadata_json=data["metadata"],
        )
        self._session.add(row)
        self._session.flush()
        return self._from_row(row)

    def get(self, workflow_run_id: str) -> WorkflowRun | None:
        row = self._session.get(WorkflowRunRow, workflow_run_id)
        return self._from_row(row) if row is not None else None

    def list_all(self, *, limit: int = 1000, offset: int = 0) -> list[WorkflowRun]:
        stmt = (
            select(WorkflowRunRow)
            .order_by(WorkflowRunRow.imported_at, WorkflowRunRow.workflow_run_id)
            .offset(max(0, offset))
            .limit(max(1, limit))
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    def list_by_artifact_digest(self, sha256: str, *, limit: int = 1000) -> list[WorkflowRun]:
        """Return workflow runs that list the digest as an input or output."""
        runs: list[WorkflowRun] = []
        for run in self.list_all(limit=limit):
            if sha256 in run.input_artifact_digests or sha256 in run.output_artifact_digests:
                runs.append(run)
        return runs

    @staticmethod
    def _from_row(row: WorkflowRunRow) -> WorkflowRun:
        return WorkflowRun.model_validate(
            {
                "schema_version": row.schema_version,
                "workflow_run_id": row.workflow_run_id,
                "platform": row.platform,
                "workflow_name": row.workflow_name,
                "source_revision": row.source_revision,
                "config_fingerprint": row.config_fingerprint,
                "parameter_fingerprint": row.parameter_fingerprint,
                "exit_status": row.exit_status,
                "started_at": _utc(row.started_at),
                "completed_at": _utc(row.completed_at),
                "imported_at": _utc(row.imported_at),
                "input_artifact_digests": row.input_artifact_digests_json,
                "output_artifact_digests": row.output_artifact_digests_json,
                "missing_fields": row.missing_fields_json,
                "metadata": row.metadata_json,
            }
        )


class EvidenceRecordRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, record: EvidenceRecord) -> EvidenceRecord:
        data = record.model_dump(mode="json")
        row = EvidenceRecordRow(
            evidence_id=record.evidence_id,
            schema_version=record.schema_version,
            artifact_sha256=record.artifact_sha256,
            analysis_run_id=record.analysis_run_id,
            workflow_run_id=record.workflow_run_id,
            check_name=record.check_name,
            plugin_id=record.plugin_id,
            plugin_version=record.plugin_version,
            tool_name=record.tool_name,
            tool_version=record.tool_version,
            configuration_json=data["configuration"],
            result_state=record.result_state.value,
            summary=record.summary,
            details_json=data["details"],
            evidence_refs_json=data["evidence_refs"],
            started_at=record.started_at,
            completed_at=record.completed_at,
            limitations_json=data["limitations"],
            created_at=record.created_at,
        )
        self._session.add(row)
        self._session.flush()
        return self._from_row(row)

    def get(self, evidence_id: str) -> EvidenceRecord | None:
        row = self._session.get(EvidenceRecordRow, evidence_id)
        return self._from_row(row) if row is not None else None

    def list_by_artifact(self, artifact_sha256: str, *, limit: int = 100) -> list[EvidenceRecord]:
        stmt = (
            select(EvidenceRecordRow)
            .where(EvidenceRecordRow.artifact_sha256 == artifact_sha256)
            .order_by(EvidenceRecordRow.created_at, EvidenceRecordRow.evidence_id)
            .limit(limit)
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    def list_by_analysis(self, analysis_run_id: str, *, limit: int = 1000) -> list[EvidenceRecord]:
        stmt = (
            select(EvidenceRecordRow)
            .where(EvidenceRecordRow.analysis_run_id == analysis_run_id)
            .order_by(EvidenceRecordRow.created_at, EvidenceRecordRow.evidence_id)
            .limit(limit)
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    def list_by_workflow(self, workflow_run_id: str, *, limit: int = 1000) -> list[EvidenceRecord]:
        stmt = (
            select(EvidenceRecordRow)
            .where(EvidenceRecordRow.workflow_run_id == workflow_run_id)
            .order_by(EvidenceRecordRow.created_at, EvidenceRecordRow.evidence_id)
            .limit(limit)
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    def list_all(self, *, limit: int = 10000) -> list[EvidenceRecord]:
        stmt = (
            select(EvidenceRecordRow)
            .order_by(EvidenceRecordRow.created_at, EvidenceRecordRow.evidence_id)
            .limit(max(1, limit))
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    @staticmethod
    def _from_row(row: EvidenceRecordRow) -> EvidenceRecord:
        return EvidenceRecord.model_validate(
            {
                "schema_version": row.schema_version,
                "evidence_id": row.evidence_id,
                "artifact_sha256": row.artifact_sha256,
                "analysis_run_id": row.analysis_run_id,
                "workflow_run_id": row.workflow_run_id,
                "check_name": row.check_name,
                "plugin_id": row.plugin_id,
                "plugin_version": row.plugin_version,
                "tool_name": row.tool_name,
                "tool_version": row.tool_version,
                "configuration": row.configuration_json,
                "result_state": row.result_state,
                "summary": row.summary,
                "details": row.details_json,
                "evidence_refs": row.evidence_refs_json,
                "started_at": _utc(row.started_at),
                "completed_at": _utc(row.completed_at),
                "limitations": row.limitations_json,
                "created_at": _utc(row.created_at),
            }
        )


class ProvenanceEdgeRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, edge: ProvenanceEdge) -> ProvenanceEdge:
        row = ProvenanceEdgeRow(
            edge_id=edge.edge_id,
            schema_version=edge.schema_version,
            workflow_run_id=edge.workflow_run_id,
            source_type=edge.source_type.value,
            source_id=edge.source_id,
            target_type=edge.target_type.value,
            target_id=edge.target_id,
            relation=edge.relation,
            inferred=edge.inferred,
            evidence_refs_json=edge.evidence_refs,
            created_at=edge.created_at,
        )
        self._session.add(row)
        self._session.flush()
        return self._from_row(row)

    def list_by_workflow(self, workflow_run_id: str) -> list[ProvenanceEdge]:
        stmt = (
            select(ProvenanceEdgeRow)
            .where(ProvenanceEdgeRow.workflow_run_id == workflow_run_id)
            .order_by(ProvenanceEdgeRow.created_at, ProvenanceEdgeRow.edge_id)
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    @staticmethod
    def _from_row(row: ProvenanceEdgeRow) -> ProvenanceEdge:
        return ProvenanceEdge.model_validate(
            {
                "schema_version": row.schema_version,
                "edge_id": row.edge_id,
                "workflow_run_id": row.workflow_run_id,
                "source_type": row.source_type,
                "source_id": row.source_id,
                "target_type": row.target_type,
                "target_id": row.target_id,
                "relation": row.relation,
                "inferred": row.inferred,
                "evidence_refs": row.evidence_refs_json,
                "created_at": _utc(row.created_at),
            }
        )


class PolicyDecisionRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, decision: PolicyDecision) -> PolicyDecision:
        row = PolicyDecisionRow(
            decision_id=decision.decision_id,
            schema_version=decision.schema_version,
            artifact_sha256=decision.artifact_sha256,
            policy_id=decision.policy_id,
            policy_version=decision.policy_version,
            outcome=decision.outcome.value,
            evidence_refs_json=decision.evidence_refs,
            rationale=decision.rationale,
            limitations_json=decision.limitations,
            decided_at=decision.decided_at,
            approver=decision.approver,
            approved_at=decision.approved_at,
        )
        self._session.add(row)
        self._session.flush()
        return self._from_row(row)

    def get(self, decision_id: str) -> PolicyDecision | None:
        row = self._session.get(PolicyDecisionRow, decision_id)
        return self._from_row(row) if row is not None else None

    @staticmethod
    def _from_row(row: PolicyDecisionRow) -> PolicyDecision:
        return PolicyDecision.model_validate(
            {
                "schema_version": row.schema_version,
                "decision_id": row.decision_id,
                "artifact_sha256": row.artifact_sha256,
                "policy_id": row.policy_id,
                "policy_version": row.policy_version,
                "outcome": row.outcome,
                "evidence_refs": row.evidence_refs_json,
                "rationale": row.rationale,
                "limitations": row.limitations_json,
                "decided_at": _utc(row.decided_at),
                "approver": row.approver,
                "approved_at": _utc(row.approved_at),
            }
        )


class ExperimentRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, experiment: Experiment) -> Experiment:
        data = experiment.model_dump(mode="json")
        row = ExperimentRow(
            experiment_id=experiment.experiment_id,
            schema_version=experiment.schema_version,
            scenario_id=experiment.scenario_id,
            scenario_version=experiment.scenario_version,
            seed=experiment.seed,
            target_description=experiment.target_description,
            baseline_job_id=experiment.baseline_job_id,
            faulted_job_id=experiment.faulted_job_id,
            resource_budget_json=data["resource_budget"],
            result_state=experiment.result_state.value,
            differences_json=data["differences"],
            cleanup_outcome=experiment.cleanup_outcome,
            created_at=experiment.created_at,
            completed_at=experiment.completed_at,
        )
        self._session.add(row)
        self._session.flush()
        return self._from_row(row)

    def get(self, experiment_id: str) -> Experiment | None:
        row = self._session.get(ExperimentRow, experiment_id)
        return self._from_row(row) if row is not None else None

    def list(self, *, limit: int = 100, offset: int = 0) -> list[Experiment]:
        stmt = (
            select(ExperimentRow)
            .order_by(ExperimentRow.created_at, ExperimentRow.experiment_id)
            .offset(max(0, offset))
            .limit(max(1, limit))
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    @staticmethod
    def _from_row(row: ExperimentRow) -> Experiment:
        return Experiment.model_validate(
            {
                "schema_version": row.schema_version,
                "experiment_id": row.experiment_id,
                "scenario_id": row.scenario_id,
                "scenario_version": row.scenario_version,
                "seed": row.seed,
                "target_description": row.target_description,
                "baseline_job_id": row.baseline_job_id,
                "faulted_job_id": row.faulted_job_id,
                "resource_budget": row.resource_budget_json,
                "result_state": row.result_state,
                "differences": row.differences_json,
                "cleanup_outcome": row.cleanup_outcome,
                "created_at": _utc(row.created_at),
                "completed_at": _utc(row.completed_at),
            }
        )


class GateIntakeRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, gate: GateIntake) -> GateIntake:
        row = GateIntakeRow(
            gate_id=gate.gate_id,
            schema_version=gate.schema_version,
            artifact_id=gate.artifact_id,
            artifact_sha256=gate.artifact_sha256,
            state=gate.state.value,
            policy_id=gate.policy_id,
            policy_version=gate.policy_version,
            decision_id=gate.decision_id,
            approval_id=gate.approval_id,
            import_context_json=gate.model_dump(mode="json")["import_context"],
            checks_completed_at=gate.checks_completed_at,
            policy_evaluated_at=gate.policy_evaluated_at,
            created_at=gate.created_at,
            updated_at=gate.updated_at,
        )
        self._session.add(row)
        self._session.flush()
        return self._from_row(row)

    def get(self, gate_id: str) -> GateIntake | None:
        row = self._session.get(GateIntakeRow, gate_id)
        return self._from_row(row) if row is not None else None

    def update(self, gate: GateIntake) -> GateIntake:
        row = self._session.get(GateIntakeRow, gate.gate_id)
        if row is None:
            raise NotFoundError(f"Gate intake '{gate.gate_id}' was not found.")
        row.artifact_id = gate.artifact_id
        row.artifact_sha256 = gate.artifact_sha256
        row.state = gate.state.value
        row.policy_id = gate.policy_id
        row.policy_version = gate.policy_version
        row.decision_id = gate.decision_id
        row.approval_id = gate.approval_id
        row.import_context_json = gate.model_dump(mode="json")["import_context"]
        row.checks_completed_at = gate.checks_completed_at
        row.policy_evaluated_at = gate.policy_evaluated_at
        row.updated_at = gate.updated_at
        self._session.flush()
        return self._from_row(row)

    def list_by_artifact_sha256(self, sha256: str) -> list[GateIntake]:
        stmt = (
            select(GateIntakeRow)
            .where(GateIntakeRow.artifact_sha256 == sha256)
            .order_by(GateIntakeRow.created_at, GateIntakeRow.gate_id)
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    def list_all(self, *, limit: int = 1000, offset: int = 0) -> list[GateIntake]:
        stmt = (
            select(GateIntakeRow)
            .order_by(GateIntakeRow.created_at, GateIntakeRow.gate_id)
            .offset(max(0, offset))
            .limit(max(1, limit))
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    @staticmethod
    def _from_row(row: GateIntakeRow) -> GateIntake:
        return GateIntake.model_validate(
            {
                "schema_version": row.schema_version,
                "gate_id": row.gate_id,
                "artifact_id": row.artifact_id,
                "artifact_sha256": row.artifact_sha256,
                "state": row.state,
                "policy_id": row.policy_id,
                "policy_version": row.policy_version,
                "decision_id": row.decision_id,
                "approval_id": row.approval_id,
                "import_context": row.import_context_json,
                "checks_completed_at": _utc(row.checks_completed_at),
                "policy_evaluated_at": _utc(row.policy_evaluated_at),
                "created_at": _utc(row.created_at),
                "updated_at": _utc(row.updated_at),
            }
        )


class GateApprovalRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, approval: GateApproval) -> GateApproval:
        row = GateApprovalRow(
            approval_id=approval.approval_id,
            schema_version=approval.schema_version,
            gate_id=approval.gate_id,
            artifact_id=approval.artifact_id,
            artifact_sha256=approval.artifact_sha256,
            policy_id=approval.policy_id,
            policy_version=approval.policy_version,
            decision_id=approval.decision_id,
            policy_outcome=approval.policy_outcome.value,
            evidence_digest=approval.evidence_digest,
            evidence_refs_json=approval.evidence_refs,
            approver=approval.approver,
            action=approval.action.value,
            rationale=approval.rationale,
            status=approval.status.value,
            invalidated_reason=approval.invalidated_reason,
            invalidated_at=approval.invalidated_at,
            decided_at=approval.decided_at,
        )
        self._session.add(row)
        self._session.flush()
        return self._from_row(row)

    def get(self, approval_id: str) -> GateApproval | None:
        row = self._session.get(GateApprovalRow, approval_id)
        return self._from_row(row) if row is not None else None

    def update(self, approval: GateApproval) -> GateApproval:
        row = self._session.get(GateApprovalRow, approval.approval_id)
        if row is None:
            raise NotFoundError(f"Approval '{approval.approval_id}' was not found.")
        row.status = approval.status.value
        row.invalidated_reason = approval.invalidated_reason
        row.invalidated_at = approval.invalidated_at
        self._session.flush()
        return self._from_row(row)

    def list_by_gate(self, gate_id: str) -> list[GateApproval]:
        stmt = (
            select(GateApprovalRow)
            .where(GateApprovalRow.gate_id == gate_id)
            .order_by(GateApprovalRow.decided_at, GateApprovalRow.approval_id)
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    @staticmethod
    def _from_row(row: GateApprovalRow) -> GateApproval:
        return GateApproval.model_validate(
            {
                "schema_version": row.schema_version,
                "approval_id": row.approval_id,
                "gate_id": row.gate_id,
                "artifact_id": row.artifact_id,
                "artifact_sha256": row.artifact_sha256,
                "policy_id": row.policy_id,
                "policy_version": row.policy_version,
                "decision_id": row.decision_id,
                "policy_outcome": row.policy_outcome,
                "evidence_digest": row.evidence_digest,
                "evidence_refs": row.evidence_refs_json,
                "approver": row.approver,
                "action": row.action,
                "rationale": row.rationale,
                "status": row.status,
                "invalidated_reason": row.invalidated_reason,
                "invalidated_at": _utc(row.invalidated_at),
                "decided_at": _utc(row.decided_at),
            }
        )


class ExportRecordRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, record: ExportRecord) -> ExportRecord:
        data = record.model_dump(mode="json")
        row = ExportRecordRow(
            export_id=record.export_id,
            schema_version=record.schema_version,
            gate_id=record.gate_id,
            artifact_id=record.artifact_id,
            artifact_sha256=record.artifact_sha256,
            approval_id=record.approval_id,
            manifest_sha256=record.manifest_sha256,
            signature_sha256=record.signature_sha256,
            in_toto_statement_sha256=record.in_toto_statement_sha256,
            in_toto_signature_sha256=record.in_toto_signature_sha256,
            signer_certificate_sha256=record.signer_certificate_sha256,
            signature_algorithm=record.signature_algorithm,
            tool_name=record.tool_name,
            tool_version=record.tool_version,
            included_files_json=data["included_files"],
            destination=record.destination,
            purpose=record.purpose,
            export_context_json=data["export_context"],
            exported_by=record.exported_by,
            exported_at=record.exported_at,
            storage_key=record.storage_key,
        )
        self._session.add(row)
        self._session.flush()
        return self._from_row(row)

    def get(self, export_id: str) -> ExportRecord | None:
        row = self._session.get(ExportRecordRow, export_id)
        return self._from_row(row) if row is not None else None

    def list_by_gate(self, gate_id: str) -> list[ExportRecord]:
        stmt = (
            select(ExportRecordRow)
            .where(ExportRecordRow.gate_id == gate_id)
            .order_by(ExportRecordRow.exported_at, ExportRecordRow.export_id)
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    @staticmethod
    def _from_row(row: ExportRecordRow) -> ExportRecord:
        return ExportRecord.model_validate(
            {
                "schema_version": row.schema_version,
                "export_id": row.export_id,
                "gate_id": row.gate_id,
                "artifact_id": row.artifact_id,
                "artifact_sha256": row.artifact_sha256,
                "approval_id": row.approval_id,
                "manifest_sha256": row.manifest_sha256,
                "signature_sha256": row.signature_sha256,
                "in_toto_statement_sha256": row.in_toto_statement_sha256,
                "in_toto_signature_sha256": row.in_toto_signature_sha256,
                "signer_certificate_sha256": row.signer_certificate_sha256,
                "signature_algorithm": row.signature_algorithm,
                "tool_name": row.tool_name,
                "tool_version": row.tool_version,
                "included_files": [
                    ExportIncludedFile.model_validate(item).model_dump(mode="json")
                    for item in row.included_files_json
                ],
                "destination": row.destination,
                "purpose": row.purpose,
                "export_context": row.export_context_json,
                "exported_by": row.exported_by,
                "exported_at": _utc(row.exported_at),
                "storage_key": row.storage_key,
            }
        )


class AuditEventRepository:
    """Append-only repository: it exposes no update or delete operations."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def append(self, event: AuditEvent) -> AuditEvent:
        if event.sequence is not None:
            raise ConflictError("New audit events must not set a sequence number.")
        row = AuditEventRow(
            audit_event_id=event.audit_event_id,
            schema_version=event.schema_version,
            action=event.action.value,
            actor=event.actor,
            entity_type=event.entity_type,
            entity_id=event.entity_id,
            occurred_at=event.occurred_at,
            details_json=event.model_dump(mode="json")["details"],
        )
        self._session.add(row)
        self._session.flush()
        return self._from_row(row)

    def list_events(self, *, limit: int = 100, after_sequence: int = 0) -> list[AuditEvent]:
        stmt = (
            select(AuditEventRow)
            .where(AuditEventRow.sequence > after_sequence)
            .order_by(AuditEventRow.sequence)
            .limit(max(1, limit))
        )
        return [self._from_row(row) for row in self._session.scalars(stmt)]

    @staticmethod
    def _from_row(row: AuditEventRow) -> AuditEvent:
        return AuditEvent.model_validate(
            {
                "schema_version": row.schema_version,
                "audit_event_id": row.audit_event_id,
                "sequence": row.sequence,
                "action": row.action,
                "actor": row.actor,
                "entity_type": row.entity_type,
                "entity_id": row.entity_id,
                "occurred_at": _utc(row.occurred_at),
                "details": row.details_json,
            }
        )
