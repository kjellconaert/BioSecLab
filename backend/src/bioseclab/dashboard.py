"""Dashboard aggregate over stored assurance records. It adds no business rules."""

from __future__ import annotations

from pydantic import AwareDatetime, Field
from sqlalchemy.orm import Session, sessionmaker

from bioseclab.domain import (
    SCHEMA_VERSION,
    Artifact,
    ContractModel,
    Experiment,
    Finding,
    GateIntake,
    GateState,
    Job,
    JobState,
    ResultState,
    SchemaVersion,
    Severity,
    StorageNamespace,
    WorkflowRun,
    utc_now,
)
from bioseclab.persistence.database import session_scope
from bioseclab.persistence.repositories import (
    ArtifactRepository,
    ExperimentRepository,
    FindingRepository,
    GateIntakeRepository,
    JobRepository,
    WorkflowRunRepository,
)

_RECENT_LIMIT = 6


class DashboardCounts(ContractModel):
    artifacts_total: int = 0
    artifacts_by_namespace: dict[str, int] = Field(default_factory=dict)
    jobs_by_state: dict[str, int] = Field(default_factory=dict)
    findings_total: int = 0
    findings_by_status: dict[str, int] = Field(default_factory=dict)
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    workflow_runs_total: int = 0
    experiments_total: int = 0
    experiments_by_result: dict[str, int] = Field(default_factory=dict)
    gate_intakes_total: int = 0
    gate_by_state: dict[str, int] = Field(default_factory=dict)
    pending_approval_count: int = 0


class DashboardSummary(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    generated_at: AwareDatetime
    counts: DashboardCounts
    recent_jobs: list[Job] = Field(default_factory=list)
    recent_artifacts: list[Artifact] = Field(default_factory=list)
    recent_findings: list[Finding] = Field(default_factory=list)
    recent_workflows: list[WorkflowRun] = Field(default_factory=list)
    recent_experiments: list[Experiment] = Field(default_factory=list)
    pending_approvals: list[GateIntake] = Field(default_factory=list)
    limitations: list[str] = Field(
        default_factory=lambda: [
            "Dashboard counts reflect stored records only; they are not a security "
            "or quality score.",
            "Missing checks and warnings stay visible on detail pages and never become PASS.",
            "Sample identifiers and unbounded metadata are hidden by default in the web interface.",
        ]
    )


class DashboardService:
    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def summary(self) -> DashboardSummary:
        with session_scope(self._session_factory) as session:
            jobs = JobRepository(session).list(limit=10000)
            artifacts = ArtifactRepository(session).list(limit=10000)
            findings = FindingRepository(session).list_all(limit=10000)
            workflows = WorkflowRunRepository(session).list_all(limit=10000)
            experiments = ExperimentRepository(session).list(limit=10000)
            gates = GateIntakeRepository(session).list_all(limit=10000)
        counts = DashboardCounts(
            artifacts_total=len(artifacts),
            artifacts_by_namespace={
                item.value: sum(1 for artifact in artifacts if artifact.storage_namespace == item)
                for item in StorageNamespace
            },
            jobs_by_state={
                item.value: sum(1 for job in jobs if job.state == item) for item in JobState
            },
            findings_total=len(findings),
            findings_by_status={
                item.value: sum(1 for finding in findings if finding.status == item)
                for item in ResultState
            },
            findings_by_severity={
                item.value: sum(1 for finding in findings if finding.severity == item)
                for item in Severity
            },
            workflow_runs_total=len(workflows),
            experiments_total=len(experiments),
            experiments_by_result={
                item.value: sum(1 for experiment in experiments if experiment.result_state == item)
                for item in ResultState
            },
            gate_intakes_total=len(gates),
            gate_by_state={
                item.value: sum(1 for gate in gates if gate.state == item) for item in GateState
            },
            pending_approval_count=sum(1 for gate in gates if gate.state == GateState.EVALUATED),
        )
        pending = [gate for gate in gates if gate.state == GateState.EVALUATED]
        return DashboardSummary(
            generated_at=utc_now(),
            counts=counts,
            recent_jobs=list(reversed(jobs[-_RECENT_LIMIT:])),
            recent_artifacts=list(reversed(artifacts[-_RECENT_LIMIT:])),
            recent_findings=list(reversed(findings[-_RECENT_LIMIT:])),
            recent_workflows=list(reversed(workflows[-_RECENT_LIMIT:])),
            recent_experiments=list(reversed(experiments[-_RECENT_LIMIT:])),
            pending_approvals=list(reversed(pending[-_RECENT_LIMIT:])),
        )
