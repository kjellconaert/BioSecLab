"""Initial artifact intake and BioFile Sentinel API routes."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, cast

from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse

from bioseclab.api.schemas import AnalysisRequest, ArtifactIntakeRequest
from bioseclab.core.jobs import JobManager
from bioseclab.domain import AnalysisRun, Artifact, Finding, Job, JobState
from bioseclab.modules.sentinel import ArtifactIntakeService, SentinelService
from bioseclab.modules.sentinel.report import REPORT_CSP

router = APIRouter(tags=["sentinel"])


@router.post("/artifacts", response_model=Artifact)
def intake_artifact(payload: ArtifactIntakeRequest, request: Request) -> Artifact:
    service = cast(ArtifactIntakeService, request.app.state.artifact_intake)
    return service.intake_file(
        Path(payload.path),
        source=payload.source,
        context=payload.context,
        actor=payload.actor,
    )


@router.get("/artifacts", response_model=list[Artifact])
def list_artifacts(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[Artifact]:
    service = cast(ArtifactIntakeService, request.app.state.artifact_intake)
    return service.list_artifacts(limit=limit, offset=offset)


@router.get("/artifacts/{artifact_id}", response_model=Artifact)
def get_artifact(artifact_id: str, request: Request) -> Artifact:
    service = cast(ArtifactIntakeService, request.app.state.artifact_intake)
    return service.get_artifact(artifact_id)


@router.get("/artifacts/{artifact_id}/analyses", response_model=list[AnalysisRun])
def list_artifact_analyses(
    artifact_id: str,
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[AnalysisRun]:
    service = cast(SentinelService, request.app.state.sentinel_service)
    return service.list_analyses(artifact_id=artifact_id, limit=limit, offset=offset)


@router.post("/artifacts/{artifact_id}/analyses", response_model=Job)
def submit_analysis(artifact_id: str, payload: AnalysisRequest, request: Request) -> Job:
    service = cast(SentinelService, request.app.state.sentinel_service)
    job_manager = cast(JobManager, request.app.state.job_manager)
    return service.submit_analysis(job_manager, artifact_id, actor=payload.actor)


@router.get("/jobs", response_model=list[Job])
def list_jobs(
    request: Request,
    state: Annotated[JobState | None, Query()] = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[Job]:
    job_manager = cast(JobManager, request.app.state.job_manager)
    return job_manager.list_jobs(state=state, limit=limit, offset=offset)


@router.get("/jobs/{job_id}", response_model=Job)
def get_job(job_id: str, request: Request) -> Job:
    job_manager = cast(JobManager, request.app.state.job_manager)
    return job_manager.get_job(job_id)


@router.post("/jobs/{job_id}/cancel", response_model=Job)
def cancel_job(job_id: str, request: Request) -> Job:
    job_manager = cast(JobManager, request.app.state.job_manager)
    return job_manager.request_cancel(job_id)


@router.get("/analyses", response_model=list[AnalysisRun])
def list_analyses(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[AnalysisRun]:
    service = cast(SentinelService, request.app.state.sentinel_service)
    return service.list_analyses(limit=limit, offset=offset)


@router.get("/findings", response_model=list[Finding])
def list_findings(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[Finding]:
    service = cast(SentinelService, request.app.state.sentinel_service)
    return service.list_findings(limit=limit, offset=offset)


@router.get("/analyses/{analysis_run_id}", response_model=AnalysisRun)
def get_analysis(analysis_run_id: str, request: Request) -> AnalysisRun:
    service = cast(SentinelService, request.app.state.sentinel_service)
    return service.get_analysis(analysis_run_id)


@router.get("/analyses/{analysis_run_id}/report")
def get_report(analysis_run_id: str, request: Request) -> JSONResponse:
    service = cast(SentinelService, request.app.state.sentinel_service)
    report = service.get_report(analysis_run_id)
    return JSONResponse(content=report.model_dump(mode="json"))


@router.get("/analyses/{analysis_run_id}/report.html")
def get_report_html(analysis_run_id: str, request: Request) -> HTMLResponse:
    service = cast(SentinelService, request.app.state.sentinel_service)
    html = service.get_report_html(analysis_run_id)
    return HTMLResponse(
        content=html,
        headers={
            "Content-Security-Policy": REPORT_CSP,
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        },
    )
