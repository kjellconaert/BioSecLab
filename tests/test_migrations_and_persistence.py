from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import inspect
from sqlalchemy.orm import Session, sessionmaker

from bioseclab.config import Settings
from bioseclab.domain import (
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
)
from bioseclab.errors import NotFoundError
from bioseclab.persistence.database import create_db_engine, session_scope
from bioseclab.persistence.migrations import run_migrations
from bioseclab.persistence.models import Base
from bioseclab.persistence.repositories import (
    AnalysisRunRepository,
    ArtifactRepository,
    AuditEventRepository,
    EvidenceRecordRepository,
    ExperimentRepository,
    FindingRepository,
    JobRepository,
    PolicyDecisionRepository,
    ProvenanceEdgeRepository,
    WorkflowRunRepository,
)

SHA = "c" * 64
NOW = datetime(2026, 2, 1, 9, 30, tzinfo=UTC)


def test_initial_migration_matches_models_and_creates_all_tables(
    settings: Settings,
) -> None:
    settings.ensure_data_dir()
    run_migrations(settings.database_url)
    engine = create_db_engine(settings.database_url)
    try:
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        expected = {
            "alembic_version",
            "artifacts",
            "analysis_runs",
            "jobs",
            "findings",
            "evidence_records",
            "workflow_runs",
            "provenance_edges",
            "policy_decisions",
            "gate_intakes",
            "gate_approvals",
            "export_records",
            "experiments",
            "audit_events",
        }
        assert expected.issubset(tables)
        with engine.connect() as connection:
            context = MigrationContext.configure(connection, opts={"compare_type": True})
            diff = compare_metadata(context, Base.metadata)
        assert diff == []
    finally:
        engine.dispose()


def test_all_contract_repositories_round_trip(session_factory: sessionmaker[Session]) -> None:
    with session_scope(session_factory) as session:
        jobs = JobRepository(session)
        job = jobs.add(
            Job(
                job_id="job-1",
                job_type="demo",
                parameters={"alpha": 1},
                created_at=NOW,
                updated_at=NOW,
            )
        )
        running = job.model_copy(update={"state": JobState.RUNNING, "started_at": NOW})
        running = type(job).model_validate(running.model_dump())
        jobs.update(running)
        with pytest.raises(NotFoundError):
            jobs.update(Job(job_id="missing", job_type="demo", created_at=NOW, updated_at=NOW))

        artifacts = ArtifactRepository(session)
        artifact = artifacts.add(
            Artifact(
                artifact_id="artifact-1",
                sha256=SHA,
                size_bytes=10,
                original_filename="synthetic.fastq",
                storage_key=cas_storage_key(SHA),
                created_at=NOW,
            )
        )
        assert artifacts.get("artifact-1") == artifact

        analyses = AnalysisRunRepository(session)
        run = analyses.add(
            AnalysisRun(
                analysis_run_id="run-1",
                artifact_ids=["artifact-1"],
                job_id="job-1",
                analysis_type="sentinel",
                result_state=ResultState.NOT_RUN,
                started_at=NOW,
            )
        )
        assert analyses.get("run-1") == run

        workflows = WorkflowRunRepository(session)
        workflow = workflows.add(
            WorkflowRun(
                workflow_run_id="wf-1",
                platform=WorkflowPlatform.SNAKEMAKE,
                workflow_name="synthetic",
                imported_at=NOW,
                missing_fields=["source_revision"],
            )
        )
        assert workflows.get("wf-1") == workflow

        findings = FindingRepository(session)
        finding = findings.add(
            Finding(
                finding_id="finding-1",
                analysis_run_id="run-1",
                artifact_sha256=SHA,
                code="CHECK_NOT_RUN",
                severity=Severity.LOW,
                status=ResultState.NOT_RUN,
                message="Validator unavailable",
                created_at=NOW,
            )
        )
        assert findings.list_by_analysis("run-1") == [finding]

        evidence = EvidenceRecordRepository(session)
        record = evidence.add(
            EvidenceRecord(
                evidence_id="evidence-1",
                artifact_sha256=SHA,
                analysis_run_id="run-1",
                check_name="example.check",
                plugin_id="example-validator",
                plugin_version="1.0.0",
                result_state=ResultState.PASS,
                created_at=NOW,
            )
        )
        assert evidence.list_by_artifact(SHA) == [record]

        edges = ProvenanceEdgeRepository(session)
        edge = edges.add(
            ProvenanceEdge(
                edge_id="edge-1",
                workflow_run_id="wf-1",
                source_type=ProvenanceNodeType.ARTIFACT,
                source_id=SHA,
                target_type=ProvenanceNodeType.WORKFLOW,
                target_id="wf-1",
                relation="consumed_by",
                created_at=NOW,
            )
        )
        assert edges.list_by_workflow("wf-1") == [edge]

        decisions = PolicyDecisionRepository(session)
        decision = decisions.add(
            PolicyDecision(
                decision_id="decision-1",
                artifact_sha256=SHA,
                policy_id="default",
                policy_version="1.0",
                outcome=PolicyOutcome.NEEDS_REVIEW,
                decided_at=NOW,
            )
        )
        assert decisions.get("decision-1") == decision

        experiments = ExperimentRepository(session)
        experiment = experiments.add(
            Experiment(
                experiment_id="exp-1",
                scenario_id="missing-input",
                scenario_version="1.0",
                seed=7,
                target_description="synthetic toy pipeline",
                baseline_job_id="job-1",
                resource_budget=ResourceBudget(
                    timeout_seconds=10,
                    cpu_count=1,
                    memory_mb=128,
                    pids_limit=16,
                    max_output_bytes=1024,
                ),
                created_at=NOW,
            )
        )
        assert experiments.get("exp-1") == experiment

        audit_repo = AuditEventRepository(session)
        event_1 = audit_repo.append(
            AuditEvent(
                audit_event_id="audit-1",
                action=AuditAction.ARTIFACT_INTAKE,
                actor="tester",
                occurred_at=NOW,
                details={"entity": "artifact-1"},
            )
        )
        event_2 = audit_repo.append(
            AuditEvent(
                audit_event_id="audit-2",
                action=AuditAction.EXPORT,
                actor="tester",
                occurred_at=NOW + timedelta(seconds=1),
                details={},
            )
        )
        assert (event_1.sequence, event_2.sequence) == (1, 2)
        assert len(audit_repo.list_events(limit=10)) == 2

    with session_scope(session_factory) as session:
        stored_job = JobRepository(session).get("job-1")
        assert stored_job is not None
        assert stored_job.state == JobState.RUNNING
        assert stored_job.parameters == {"alpha": 1}
        assert JobRepository(session).list(state=JobState.QUEUED) == []


def test_job_failed_round_trip(session_factory: sessionmaker[Session]) -> None:
    with session_scope(session_factory) as session:
        repo = JobRepository(session)
        job = repo.add(
            Job(
                job_id="job-f",
                job_type="demo",
                state=JobState.FAILED,
                started_at=NOW,
                finished_at=NOW + timedelta(seconds=1),
                created_at=NOW,
                updated_at=NOW + timedelta(seconds=1),
                error=JobError(code="JOB_FAILED", message="failure", details={"n": 1}),
            )
        )
        assert job.state == JobState.FAILED
        stored = repo.get("job-f")
        assert stored is not None
        assert stored.error is not None
        assert stored.error.code == "JOB_FAILED"
