"""Health endpoint used by the frontend shell and local smoke checks."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from bioseclab import API_VERSION, __version__
from bioseclab.api.schemas import HealthResponse, JobManagerHealth
from bioseclab.domain import SCHEMA_VERSION
from bioseclab.plugins import PluginRegistry

router = APIRouter(tags=["system"])


@router.get("/health", response_model=HealthResponse)
def health(request: Request) -> Response:
    state = request.app.state
    settings = state.settings
    database_ok = True
    try:
        with state.session_factory() as session:
            session.execute(text("SELECT 1"))
    except SQLAlchemyError:
        database_ok = False
    registry: PluginRegistry = state.plugin_registry
    job_manager = state.job_manager
    payload = HealthResponse(
        schema_version=SCHEMA_VERSION,
        status="ok" if database_ok else "degraded",
        service="BioSecLab",
        version=__version__,
        api_version=API_VERSION,
        database="ok" if database_ok else "error",
        execution_mode=settings.execution_mode,
        plugins_loaded=len(registry),
        job_manager=JobManagerHealth(
            running=job_manager.running,
            max_concurrency=job_manager.max_concurrency,
        ),
    )
    if not database_ok:
        return JSONResponse(status_code=503, content=payload.model_dump(mode="json"))
    return JSONResponse(status_code=200, content=payload.model_dump(mode="json"))
