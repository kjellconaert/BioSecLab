"""One-command offline synthetic demonstration across intake, Sentinel, workflow, Chaos, Gate."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime

from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import (
    SCHEMA_VERSION,
    AnalysisRun,
    Artifact,
    ContractModel,
    PolicyOutcome,
    ResultState,
    SchemaVersion,
    utc_now,
)
from bioseclab.execution import LocalSubprocessBackend, PodmanBackend
from bioseclab.modules.chaos_lab import (
    ChaosExecutionError,
    ChaosLabService,
    ExperimentReport,
)
from bioseclab.modules.gate import GateEvaluationReport, GateService
from bioseclab.modules.labrange import LabRangeCatalogueError, LabRangeService
from bioseclab.modules.sentinel import (
    ArtifactIntakeService,
    ArtifactStore,
    SentinelReport,
    SentinelService,
)
from bioseclab.modules.workflow_assurance import WorkflowAssuranceService
from bioseclab.persistence.database import create_db_engine, create_session_factory
from bioseclab.persistence.migrations import run_migrations

DEMO_NOTICE = (
    "ALL DATA IN THIS DEMO IS SYNTHETIC. LabRange fixtures are fake test inputs, not real "
    "research data. Passing selected checks does not prove safety or scientific correctness."
)


class DemoReport(ContractModel):
    schema_version: SchemaVersion = SCHEMA_VERSION
    report_type: Literal["synthetic_demo"] = "synthetic_demo"
    synthetic: Literal[True] = True
    notice: str = DEMO_NOTICE
    generated_at: AwareDatetime
    report_file: str = "demo_report.json"
    fixture_catalogue_id: str
    fixture_catalogue_version: str
    fixture_catalogue_valid: bool
    artifact: Artifact
    sentinel_analysis_run: AnalysisRun
    sentinel_report: SentinelReport
    workflow_run_id: str
    workflow_result_state: ResultState
    workflow_evidence_ids: list[str]
    workflow_missing_fields: list[str]
    chaos_report: ExperimentReport
    gate_intake_id: str
    gate_decision_id: str
    gate_outcome: PolicyOutcome
    gate_evaluation: GateEvaluationReport
    limitations: list[str]


def run_demo(
    output_dir: Path,
    *,
    base_settings: Settings | None = None,
    actor: str = "local-demo",
) -> DemoReport:
    """Run the complete synthetic demonstration offline using local services only."""
    destination = Path(output_dir).expanduser().resolve()
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    source_settings = base_settings or Settings()
    settings = source_settings.model_copy(
        update={
            "data_dir": destination,
            "database_url": f"sqlite:///{destination / 'bioseclab.sqlite3'}",
            "auto_migrate": True,
        }
    )
    settings.ensure_data_dir()
    run_migrations(settings.database_url)
    engine = create_db_engine(settings.database_url)
    try:
        session_factory = create_session_factory(engine)
        redactor = SecretRedactor()
        audit = AuditService(session_factory, redactor=redactor)
        execution_backend = (
            PodmanBackend(settings.allowed_images, redactor=redactor)
            if settings.execution_mode == "podman"
            else LocalSubprocessBackend(settings.allowed_executables, redactor=redactor)
        )
        store = ArtifactStore(settings.artifact_store_dir)
        intake = ArtifactIntakeService(
            session_factory,
            store=store,
            audit=audit,
            settings=settings,
            redactor=redactor,
        )
        sentinel = SentinelService(
            session_factory,
            store=store,
            audit=audit,
            backend=execution_backend,
            settings=settings,
            redactor=redactor,
        )
        workflow = WorkflowAssuranceService(
            session_factory,
            audit=audit,
            settings=settings,
            redactor=redactor,
        )
        gate = GateService(
            session_factory,
            store=store,
            audit=audit,
            intake=intake,
            settings=settings,
            sentinel=sentinel,
            workflow=workflow,
            redactor=redactor,
        )
        labrange = LabRangeService(settings.labrange_fixture_dir)
        verification = labrange.verify()
        if not verification.valid:
            raise LabRangeCatalogueError(
                "LabRange fixture catalogue failed verification before the demo: "
                + "; ".join(verification.errors[:5])
            )
        catalogue = labrange.get_catalogue()
        if not verification.catalogue_id or not verification.catalogue_version:
            raise LabRangeCatalogueError("LabRange verification did not report catalogue identity.")
        chaos = ChaosLabService(
            session_factory,
            audit=audit,
            settings=settings,
            labrange=labrange,
            backend=execution_backend if settings.execution_mode == "podman" else None,
            redactor=redactor,
        )

        reads_path = labrange.fixture_path("reads.fastq")
        artifact = intake.intake_file(
            reads_path,
            source="labrange-synthetic-demo",
            context={
                "synthetic": True,
                "fixture_catalogue": catalogue.catalogue_id,
                "purpose": "offline synthetic demonstration",
            },
            actor=actor,
        )
        analysis_run = sentinel.run_analysis(artifact.artifact_id, actor=actor)
        sentinel_report = sentinel.get_report(analysis_run.analysis_run_id)
        workflow_report = workflow.import_run(
            labrange.root / "workflow_run",
            platform="nextflow",
            actor=actor,
            context={
                "synthetic": True,
                "fixture_catalogue": catalogue.catalogue_id,
                "purpose": "offline synthetic demonstration",
            },
        )
        chaos_report = chaos.run_experiment(
            "truncated-input-copy",
            seed=settings.chaos_default_seed,
            actor=actor,
        )
        if chaos_report.result_state != ResultState.PASS:
            raise ChaosExecutionError(
                "Demo Chaos Lab experiment did not meet its expected observation. "
                "Inspect the stored experiment report for differences.",
                code="DEMO_CHAOS_EXPECTATION_FAILED",
            )
        gate_intake = gate.intake_artifact(
            artifact.artifact_id,
            import_context={
                "synthetic": True,
                "fixture_catalogue": catalogue.catalogue_id,
                "purpose": "offline synthetic demonstration",
            },
            actor=actor,
            run_sentinel=False,
            source="labrange_synthetic_demo",
        )
        gate_evaluation = gate.evaluate(gate_intake.gate_id, actor=actor)
        generated_at = utc_now()
        report = DemoReport(
            generated_at=generated_at,
            fixture_catalogue_id=verification.catalogue_id,
            fixture_catalogue_version=verification.catalogue_version,
            fixture_catalogue_valid=verification.valid,
            artifact=artifact,
            sentinel_analysis_run=analysis_run,
            sentinel_report=sentinel_report,
            workflow_run_id=workflow_report.workflow_run.workflow_run_id,
            workflow_result_state=workflow_report.result_state,
            workflow_evidence_ids=[item.evidence_id for item in workflow_report.evidence],
            workflow_missing_fields=workflow_report.missing_fields,
            chaos_report=chaos_report,
            gate_intake_id=gate_intake.gate_id,
            gate_decision_id=gate_evaluation.decision.decision_id,
            gate_outcome=gate_evaluation.outcome,
            gate_evaluation=gate_evaluation,
            limitations=[
                "All fixtures and generated artefacts in this demo are synthetic.",
                "Selected checks and one deterministic Chaos Lab scenario do not prove safety, "
                "scientific correctness, or production resilience.",
                "This demo evaluates Gate policy only. It does not approve or export an artefact; "
                "human approval remains an explicit separate action.",
                "External scientific validators run only when explicitly allow-listed and "
                "installed.",
            ],
        )
        report_path = destination / "demo_report.json"
        report_path.write_text(
            json.dumps(report.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        return report
    finally:
        engine.dispose()
