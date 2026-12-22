"""Dashboard API route."""

from __future__ import annotations

from typing import cast

from fastapi import APIRouter, Request

from bioseclab.dashboard import DashboardService, DashboardSummary

router = APIRouter(tags=["dashboard"])


@router.get("/dashboard", response_model=DashboardSummary)
def get_dashboard(request: Request) -> DashboardSummary:
    service = cast(DashboardService, request.app.state.dashboard_service)
    return service.summary()
