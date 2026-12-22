"""Unified reporting, evidence bundle, schema, and offline verification API routes."""

from __future__ import annotations

from typing import Any, cast

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse

from bioseclab.api.schemas import ReportBundleExportResponse
from bioseclab.errors import NotFoundError
from bioseclab.modules.reporting import (
    BundleRequest,
    BundleVerificationReport,
    ReportEnvelope,
    ReportingService,
)
from bioseclab.modules.sentinel.report import REPORT_CSP

router = APIRouter(prefix="/reports", tags=["reporting"])

_REPORT_HEADERS = {
    "Content-Security-Policy": REPORT_CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def _service(request: Request) -> ReportingService:
    return cast(ReportingService, request.app.state.reporting_service)


@router.get("/info")
def get_reporting_info(request: Request) -> JSONResponse:
    return JSONResponse(content=_service(request).describe())


@router.get("/schemas")
def list_report_schemas(request: Request) -> JSONResponse:
    return JSONResponse(
        content={
            "schema_version": "1.0",
            "schemas": _service(request).schema_documents(),
        }
    )


@router.get("/schemas/{filename}")
def get_report_schema(filename: str, request: Request) -> JSONResponse:
    documents = _service(request).schema_documents()
    schema = documents.get(filename)
    if schema is None:
        raise NotFoundError(f"Report schema '{filename}' was not found.")
    return JSONResponse(content=schema)


@router.post("/bundles", response_model=ReportBundleExportResponse)
def create_report_bundle(payload: BundleRequest, request: Request) -> ReportBundleExportResponse:
    service = _service(request)
    result = service.export_bundle(payload)
    return ReportBundleExportResponse(
        bundle_id=result.bundle_id,
        bundle_schema_version=result.bundle_schema_version,
        manifest_sha256=result.manifest_sha256,
        reports=result.reports,
        standards=result.standards,
        artifacts=result.artifacts,
        files_count=result.files_count,
        signed=result.signed,
        export_verification_passed=result.export_verification_passed,
        redaction=result.redaction,
        limitations=result.limitations,
    )


@router.get("/bundles/{bundle_id}/manifest")
def get_report_bundle_manifest(bundle_id: str, request: Request) -> JSONResponse:
    service = _service(request)
    manifest: dict[str, Any] = service.get_bundle_manifest(bundle_id)
    return JSONResponse(content=manifest)


@router.get("/bundles/{bundle_id}/verify", response_model=BundleVerificationReport)
def verify_report_bundle(bundle_id: str, request: Request) -> BundleVerificationReport:
    service = _service(request)
    directory = service.get_bundle_directory(bundle_id)
    return service.verify_bundle(directory)


@router.get("/{kind}/{report_id}", response_model=ReportEnvelope)
def get_report_envelope(kind: str, report_id: str, request: Request) -> ReportEnvelope:
    return _service(request).build_envelope(kind, report_id)


@router.get("/{kind}/{report_id}/html")
def get_report_envelope_html(kind: str, report_id: str, request: Request) -> HTMLResponse:
    service = _service(request)
    envelope = service.build_envelope(kind, report_id)
    return HTMLResponse(content=service.render_html(envelope), headers=_REPORT_HEADERS)
