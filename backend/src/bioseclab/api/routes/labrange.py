"""LabRange synthetic fixture catalogue API routes."""

from __future__ import annotations

from typing import cast

from fastapi import APIRouter, Request

from bioseclab.modules.labrange import (
    LabRangeCatalogue,
    LabRangeService,
    LabRangeVerificationReport,
)

router = APIRouter(prefix="/labrange", tags=["labrange"])


@router.get("/catalogue", response_model=LabRangeCatalogue)
def get_labrange_catalogue(request: Request) -> LabRangeCatalogue:
    service = cast(LabRangeService, request.app.state.labrange_service)
    return service.get_catalogue()


@router.get("/verify", response_model=LabRangeVerificationReport)
def verify_labrange_catalogue(request: Request) -> LabRangeVerificationReport:
    service = cast(LabRangeService, request.app.state.labrange_service)
    return service.verify()
