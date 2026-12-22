"""Workflow Assurance API routes: read-only metadata import and provenance."""

from __future__ import annotations

from pathlib import Path
from typing import cast

from fastapi import APIRouter, Query, Request

from bioseclab.api.schemas import WorkflowImportRequest
from bioseclab.domain import WorkflowRun
from bioseclab.modules.workflow_assurance import (
    ProvenanceGraph,
    ProvenancePath,
    WorkflowAssuranceService,
    WorkflowComparisonReport,
    WorkflowImportReport,
)

router = APIRouter(prefix="/workflows", tags=["workflow-assurance"])


@router.post("/import", response_model=WorkflowImportReport)
def import_workflow_run(payload: WorkflowImportRequest, request: Request) -> WorkflowImportReport:
    service = cast(WorkflowAssuranceService, request.app.state.workflow_service)
    return service.import_run(
        Path(payload.path),
        platform=payload.platform,
        actor=payload.actor,
        context=payload.context,
    )


@router.get("", response_model=list[WorkflowRun])
def list_workflow_runs(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[WorkflowRun]:
    service = cast(WorkflowAssuranceService, request.app.state.workflow_service)
    return service.list_runs(limit=limit, offset=offset)


@router.get("/compare", response_model=WorkflowComparisonReport)
def compare_workflow_runs(
    request: Request,
    left: str = Query(min_length=1, max_length=128),
    right: str = Query(min_length=1, max_length=128),
) -> WorkflowComparisonReport:
    service = cast(WorkflowAssuranceService, request.app.state.workflow_service)
    return service.compare_runs(left, right)


@router.get("/{workflow_run_id}", response_model=WorkflowRun)
def get_workflow_run(workflow_run_id: str, request: Request) -> WorkflowRun:
    service = cast(WorkflowAssuranceService, request.app.state.workflow_service)
    return service.get_run(workflow_run_id)


@router.get("/{workflow_run_id}/report", response_model=WorkflowImportReport)
def get_workflow_report(workflow_run_id: str, request: Request) -> WorkflowImportReport:
    service = cast(WorkflowAssuranceService, request.app.state.workflow_service)
    return service.get_report(workflow_run_id)


@router.get("/{workflow_run_id}/provenance", response_model=ProvenanceGraph)
def get_workflow_provenance(workflow_run_id: str, request: Request) -> ProvenanceGraph:
    service = cast(WorkflowAssuranceService, request.app.state.workflow_service)
    return service.get_provenance(workflow_run_id)


@router.get("/{workflow_run_id}/trace", response_model=ProvenancePath)
def trace_workflow_provenance(
    workflow_run_id: str,
    request: Request,
    start: str = Query(min_length=1, max_length=512),
    target: str | None = Query(default=None, max_length=512),
) -> ProvenancePath:
    service = cast(WorkflowAssuranceService, request.app.state.workflow_service)
    return service.trace(workflow_run_id, start, target)
