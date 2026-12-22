"""FastAPI application factory for the BioSecLab modular monolith."""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from bioseclab import API_VERSION, __version__
from bioseclab.api.routes.chaos import router as chaos_router
from bioseclab.api.routes.dashboard import router as dashboard_router
from bioseclab.api.routes.gate import router as gate_router
from bioseclab.api.routes.health import router as health_router
from bioseclab.api.routes.labrange import router as labrange_router
from bioseclab.api.routes.reports import router as reports_router
from bioseclab.api.routes.sentinel import router as sentinel_router
from bioseclab.api.routes.system import router as system_router
from bioseclab.api.routes.workflow import router as workflow_router
from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.jobs import JobManager
from bioseclab.core.redaction import SecretRedactor, build_redactor
from bioseclab.dashboard import DashboardService
from bioseclab.domain import SCHEMA_VERSION, AuditAction, ResourceBudget
from bioseclab.errors import BioSecLabError, ConflictError, NotFoundError
from bioseclab.execution import LocalSubprocessBackend, PodmanBackend
from bioseclab.modules.chaos_lab import (
    CHAOS_EXPERIMENT_JOB_TYPE,
    ChaosLabService,
    build_builtin_scenario_registry,
    register_chaos_plugins,
)
from bioseclab.modules.gate import GateService, register_gate_plugin
from bioseclab.modules.labrange import LabRangeService
from bioseclab.modules.reporting import ReportingService
from bioseclab.modules.sentinel import (
    SENTINEL_JOB_TYPE,
    ArtifactIntakeService,
    ArtifactStore,
    SentinelService,
    register_sentinel_plugin,
)
from bioseclab.modules.workflow_assurance import (
    WorkflowAssuranceService,
    register_workflow_plugin,
)
from bioseclab.persistence.database import create_db_engine, create_session_factory
from bioseclab.persistence.migrations import run_migrations
from bioseclab.plugins import PluginRegistry

logger = logging.getLogger(__name__)

ExecutionBackend = LocalSubprocessBackend | PodmanBackend


class _PayloadTooLargeError(Exception):
    """Internal signal raised when a streamed request body exceeds the limit."""


_FRONTEND_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


class SecurityHeadersMiddleware:
    """Add defensive response headers and prevent caching of API responses."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", ""))
        is_api = path == "/api" or path.startswith("/api/")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("x-content-type-options", "nosniff")
                headers.setdefault("x-frame-options", "DENY")
                headers.setdefault("referrer-policy", "no-referrer")
                headers.setdefault("permissions-policy", "camera=(), microphone=(), geolocation=()")
                if is_api:
                    headers.setdefault("cache-control", "no-store")
                else:
                    headers.setdefault("content-security-policy", _FRONTEND_CSP)
            await send(message)

        await self.app(scope, receive, send_with_headers)


class RequestBodyLimitMiddleware:
    """ASGI middleware that rejects HTTP request bodies above a configured byte limit."""

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        for header_name, header_value in scope.get("headers", []):
            if header_name.lower() == b"content-length":
                try:
                    declared = int(header_value)
                except ValueError:
                    declared = -1
                if declared > self.max_bytes:
                    await self._send_too_large(send)
                    return
        received = 0
        response_started = False

        async def receive_limited() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise _PayloadTooLargeError
            return message

        async def send_tracked(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, receive_limited, send_tracked)
        except _PayloadTooLargeError:
            if not response_started:
                await self._send_too_large(send)

    async def _send_too_large(self, send: Send) -> None:
        body = json.dumps(
            {
                "schema_version": SCHEMA_VERSION,
                "error": {
                    "code": "REQUEST_TOO_LARGE",
                    "message": (
                        f"Request body exceeds the configured limit of {self.max_bytes} bytes."
                    ),
                },
            }
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


def build_execution_backend(settings: Settings, redactor: SecretRedactor) -> ExecutionBackend:
    if settings.execution_mode == "podman":
        return PodmanBackend(settings.allowed_images, redactor=redactor)
    return LocalSubprocessBackend(settings.allowed_executables, redactor=redactor)


def _chaos_budget(settings: Settings) -> ResourceBudget:
    return ResourceBudget(
        timeout_seconds=settings.chaos_default_timeout_seconds,
        cpu_count=settings.chaos_default_cpu_count,
        memory_mb=settings.chaos_default_memory_mb,
        pids_limit=settings.chaos_default_pids_limit,
        max_output_bytes=settings.chaos_default_max_output_bytes,
    )


def _build_registry(settings: Settings, audit: AuditService) -> PluginRegistry:
    registry = PluginRegistry()
    register_sentinel_plugin(registry, settings)
    register_workflow_plugin(registry, settings)
    register_gate_plugin(registry, settings)
    scenarios = build_builtin_scenario_registry(_chaos_budget(settings))
    register_chaos_plugins(registry, scenarios)
    if settings.plugin_manifest_dir is None:
        return registry
    result = registry.discover_local(settings.plugin_manifest_dir)
    if result.errors:
        summary = "; ".join(f"{issue.path}: {issue.message}" for issue in result.errors)
        raise BioSecLabError(
            f"Plugin manifest discovery failed: {summary}", code="PLUGIN_DISCOVERY_FAILED"
        )
    for descriptor in result.loaded:
        audit.record(
            action=AuditAction.PLUGIN_CHANGE,
            actor="system",
            entity_type="plugin",
            entity_id=descriptor.plugin_id,
            details={
                "event": "loaded",
                "plugin_id": descriptor.plugin_id,
                "version": descriptor.version,
                "trust_level": descriptor.trust_level.value,
            },
        )
    return registry


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved_settings = settings or Settings()
    redactor = build_redactor(resolved_settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        current_settings: Settings = app.state.settings
        current_settings.ensure_data_dir()
        if current_settings.auto_migrate:
            run_migrations(current_settings.database_url)
        engine: Engine = create_db_engine(current_settings.database_url)
        session_factory: sessionmaker[Session] = create_session_factory(engine)
        audit_service = AuditService(session_factory, redactor=redactor)
        registry = _build_registry(current_settings, audit_service)
        execution_backend = build_execution_backend(current_settings, redactor)
        store = ArtifactStore(current_settings.artifact_store_dir)
        intake_service = ArtifactIntakeService(
            session_factory,
            store=store,
            audit=audit_service,
            settings=current_settings,
            redactor=redactor,
        )
        sentinel_service = SentinelService(
            session_factory,
            store=store,
            audit=audit_service,
            backend=execution_backend,
            settings=current_settings,
            redactor=redactor,
        )
        workflow_service = WorkflowAssuranceService(
            session_factory,
            audit=audit_service,
            settings=current_settings,
            redactor=redactor,
        )
        gate_service = GateService(
            session_factory,
            store=store,
            audit=audit_service,
            intake=intake_service,
            settings=current_settings,
            sentinel=sentinel_service,
            workflow=workflow_service,
            redactor=redactor,
        )
        job_manager = JobManager(
            session_factory,
            max_concurrency=current_settings.job_max_concurrency,
            max_queued=current_settings.job_max_queued,
            poll_interval_seconds=current_settings.job_poll_interval_seconds,
            redactor=redactor,
        )
        labrange_service = LabRangeService(current_settings.labrange_fixture_dir)
        chaos_service = ChaosLabService(
            session_factory,
            audit=audit_service,
            settings=current_settings,
            labrange=labrange_service,
            backend=execution_backend if current_settings.execution_mode == "podman" else None,
            redactor=redactor,
        )
        dashboard_service = DashboardService(session_factory)
        reporting_service = ReportingService(
            sentinel=sentinel_service,
            workflow=workflow_service,
            chaos=chaos_service,
            gate=gate_service,
            store=store,
            settings=current_settings,
            redactor=redactor,
        )
        job_manager.register_handler(SENTINEL_JOB_TYPE, sentinel_service.build_job_handler())
        job_manager.register_handler(CHAOS_EXPERIMENT_JOB_TYPE, chaos_service.build_job_handler())
        job_manager.start()
        app.state.engine = engine
        app.state.session_factory = session_factory
        app.state.audit_service = audit_service
        app.state.plugin_registry = registry
        app.state.execution_backend = execution_backend
        app.state.artifact_store = store
        app.state.artifact_intake = intake_service
        app.state.sentinel_service = sentinel_service
        app.state.workflow_service = workflow_service
        app.state.gate_service = gate_service
        app.state.labrange_service = labrange_service
        app.state.chaos_service = chaos_service
        app.state.dashboard_service = dashboard_service
        app.state.reporting_service = reporting_service
        app.state.job_manager = job_manager
        try:
            yield
        finally:
            job_manager.shutdown(cancel_running=True)
            engine.dispose()

    app = FastAPI(
        title="BioSecLab API",
        version=__version__,
        lifespan=lifespan,
        openapi_url="/api/v1/openapi.json",
        # Interactive docs are disabled: Swagger UI loads remote CDN assets and
        # the workbench must stay fully offline. The OpenAPI document remains
        # available at /api/v1/openapi.json for local tooling.
        docs_url=None,
        redoc_url=None,
    )
    app.state.settings = resolved_settings
    app.add_middleware(
        RequestBodyLimitMiddleware, max_bytes=resolved_settings.api_max_request_bytes
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.include_router(health_router, prefix=f"/api/{API_VERSION}")
    app.include_router(dashboard_router, prefix=f"/api/{API_VERSION}")
    app.include_router(sentinel_router, prefix=f"/api/{API_VERSION}")
    app.include_router(workflow_router, prefix=f"/api/{API_VERSION}")
    app.include_router(gate_router, prefix=f"/api/{API_VERSION}")
    app.include_router(labrange_router, prefix=f"/api/{API_VERSION}")
    app.include_router(chaos_router, prefix=f"/api/{API_VERSION}")
    app.include_router(reports_router, prefix=f"/api/{API_VERSION}")
    app.include_router(system_router, prefix=f"/api/{API_VERSION}")

    def _error_response(
        status_code: int,
        code: str,
        message: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status_code,
            headers=headers,
            content={
                "schema_version": SCHEMA_VERSION,
                "error": {"code": code, "message": message},
            },
        )

    @app.exception_handler(BioSecLabError)
    async def _handle_bioseclab_error(_request: Request, exc: BioSecLabError) -> JSONResponse:
        if isinstance(exc, NotFoundError):
            status_code = 404
        elif isinstance(exc, ConflictError):
            status_code = 409
        elif exc.code == "FILE_TOO_LARGE":
            status_code = 413
        else:
            status_code = 400
        return _error_response(status_code, exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        errors = exc.errors()
        if any(error.get("type") == "json_invalid" for error in errors):
            return _error_response(400, "INVALID_JSON", "Request body is not valid JSON.")
        parts: list[str] = []
        for error in errors[:3]:
            location = (
                ".".join(str(part) for part in error.get("loc", ()) if part not in ("body",))
                or "request"
            )
            message = str(error.get("msg", "Invalid value"))[:200]
            parts.append(f"{location}: {message}")
        summary = "; ".join(parts) or "Request validation failed."
        return _error_response(422, "REQUEST_VALIDATION_FAILED", summary)

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(
        _request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        codes = {404: "NOT_FOUND", 405: "METHOD_NOT_ALLOWED"}
        code = codes.get(exc.status_code, "HTTP_ERROR")
        detail = exc.detail if isinstance(exc.detail, str) and exc.detail else "Request failed."
        if exc.status_code == 404:
            detail = "The requested resource was not found."
        elif exc.status_code == 405:
            detail = "The HTTP method is not allowed for this route."
        return _error_response(
            exc.status_code, code, detail, headers=dict(exc.headers) if exc.headers else None
        )

    @app.exception_handler(Exception)
    async def _handle_unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
        logger.error("Unhandled API error: %s", type(exc).__name__)
        return _error_response(
            500,
            "INTERNAL_ERROR",
            "The server could not complete the request. Check the backend logs.",
        )

    frontend_dir: Path = resolved_settings.frontend_dist_dir
    if frontend_dir.is_dir() and (frontend_dir / "index.html").is_file():
        app.mount("/", StaticFiles(directory=str(frontend_dir), html=True), name="frontend")

    return app


AppEnvironment = Literal["development", "test", "production"]
