"""Airgap Scientific Gate API routes."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import cast

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse

from bioseclab.api.schemas import (
    GateDecisionRequest,
    GateEvaluateRequest,
    GateExistingArtifactIntakeRequest,
    GateExportRequest,
    GateIntakeRequest,
)
from bioseclab.domain import ExportRecord, GateApproval, GateIntake
from bioseclab.modules.gate import (
    ApprovalValidation,
    ExportVerificationReport,
    GateApprovalReport,
    GateEvaluationReport,
    GatePolicySummary,
    GateService,
)

router = APIRouter(prefix="/gate", tags=["airgap-gate"])


@router.get("/policies", response_model=list[GatePolicySummary])
def list_gate_policies(request: Request) -> list[GatePolicySummary]:
    service = cast(GateService, request.app.state.gate_service)
    return service.list_policies()


@router.post("/intakes", response_model=GateIntake)
def create_gate_intake(payload: GateIntakeRequest, request: Request) -> GateIntake:
    service = cast(GateService, request.app.state.gate_service)
    return service.intake_file(
        Path(payload.path),
        policy_ref=payload.policy_ref,
        import_context=payload.import_context,
        actor=payload.actor,
        run_sentinel=payload.run_sentinel,
        source=payload.source,
    )


@router.post("/artifacts/{artifact_id}/intake", response_model=GateIntake)
def create_gate_intake_for_artifact(
    artifact_id: str, payload: GateExistingArtifactIntakeRequest, request: Request
) -> GateIntake:
    service = cast(GateService, request.app.state.gate_service)
    return service.intake_artifact(
        artifact_id,
        policy_ref=payload.policy_ref,
        import_context=payload.import_context,
        actor=payload.actor,
        run_sentinel=payload.run_sentinel,
        source=payload.source,
    )


@router.get("/intakes", response_model=list[GateIntake])
def list_gate_intakes(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[GateIntake]:
    service = cast(GateService, request.app.state.gate_service)
    return service.list_gates(limit=limit, offset=offset)


@router.get("/intakes/{gate_id}", response_model=GateIntake)
def get_gate_intake(gate_id: str, request: Request) -> GateIntake:
    service = cast(GateService, request.app.state.gate_service)
    return service.get_gate(gate_id)


@router.get("/intakes/{gate_id}/evaluation", response_model=GateEvaluationReport)
def get_gate_evaluation(gate_id: str, request: Request) -> GateEvaluationReport:
    service = cast(GateService, request.app.state.gate_service)
    return service.get_evaluation(gate_id)


@router.post("/intakes/{gate_id}/evaluate", response_model=GateEvaluationReport)
def evaluate_gate(
    gate_id: str, payload: GateEvaluateRequest, request: Request
) -> GateEvaluationReport:
    service = cast(GateService, request.app.state.gate_service)
    return service.evaluate(gate_id, policy_ref=payload.policy_ref, actor=payload.actor)


@router.post("/intakes/{gate_id}/decisions", response_model=GateApprovalReport)
def decide_gate(gate_id: str, payload: GateDecisionRequest, request: Request) -> GateApprovalReport:
    service = cast(GateService, request.app.state.gate_service)
    return service.decide(
        gate_id,
        action=payload.action,
        approver=payload.approver,
        rationale=payload.rationale,
        actor=payload.actor,
    )


@router.get("/intakes/{gate_id}/approvals", response_model=list[GateApproval])
def list_gate_approvals(gate_id: str, request: Request) -> list[GateApproval]:
    service = cast(GateService, request.app.state.gate_service)
    return service.list_approvals(gate_id)


@router.get("/intakes/{gate_id}/approval", response_model=ApprovalValidation)
def check_gate_approval(gate_id: str, request: Request) -> ApprovalValidation:
    service = cast(GateService, request.app.state.gate_service)
    return service.check_approval(gate_id, invalidate=True)


@router.post("/intakes/{gate_id}/exports", response_model=ExportRecord)
def export_gate_artifact(
    gate_id: str, payload: GateExportRequest, request: Request
) -> ExportRecord:
    service = cast(GateService, request.app.state.gate_service)
    return service.export_artifact(
        gate_id,
        destination=payload.destination,
        purpose=payload.purpose,
        exported_by=payload.exported_by,
        export_context=payload.export_context,
    )


@router.get("/intakes/{gate_id}/exports", response_model=list[ExportRecord])
def list_gate_exports(gate_id: str, request: Request) -> list[ExportRecord]:
    service = cast(GateService, request.app.state.gate_service)
    return service.list_exports(gate_id)


@router.get("/exports/{export_id}", response_model=ExportRecord)
def get_export_record(export_id: str, request: Request) -> ExportRecord:
    service = cast(GateService, request.app.state.gate_service)
    return service.get_export(export_id)


@router.get("/exports/{export_id}/manifest")
def get_export_manifest(export_id: str, request: Request) -> JSONResponse:
    service = cast(GateService, request.app.state.gate_service)
    directory = service.get_export_directory(export_id)
    manifest_path = directory / "manifest.json"
    try:
        info = os.lstat(manifest_path)
    except OSError:
        info = None
    if info is None or not stat.S_ISREG(info.st_mode):
        return JSONResponse(
            status_code=404,
            content={
                "schema_version": "1.0",
                "error": {"code": "EXPORT_MANIFEST_MISSING", "message": "Manifest is missing."},
            },
        )
    if info.st_size > 8 * 1024 * 1024:
        return JSONResponse(
            status_code=413,
            content={
                "schema_version": "1.0",
                "error": {
                    "code": "EXPORT_MANIFEST_TOO_LARGE",
                    "message": "Manifest exceeds the size limit.",
                },
            },
        )
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return JSONResponse(
            status_code=400,
            content={
                "schema_version": "1.0",
                "error": {
                    "code": "EXPORT_MANIFEST_INVALID",
                    "message": "Manifest is unreadable or invalid.",
                },
            },
        )
    return JSONResponse(content=payload)


@router.get("/exports/{export_id}/verify", response_model=ExportVerificationReport)
def verify_export(export_id: str, request: Request) -> ExportVerificationReport:
    service = cast(GateService, request.app.state.gate_service)
    directory = service.get_export_directory(export_id)
    return service.verify_export(directory)
