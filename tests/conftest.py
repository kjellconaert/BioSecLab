from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import ResourceBudget
from bioseclab.execution import LocalSubprocessBackend
from bioseclab.modules.sentinel import ArtifactIntakeService, ArtifactStore, SentinelService
from bioseclab.persistence.database import create_db_engine, create_session_factory
from bioseclab.persistence.migrations import run_migrations


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        environment="test",
        database_url=f"sqlite:///{tmp_path / 'bioseclab.sqlite3'}",
        data_dir=tmp_path / "data",
        auto_migrate=True,
        frontend_dist_dir=tmp_path / "frontend-dist",
        job_poll_interval_seconds=0.01,
        execution_allowed_executables="",
    )


@pytest.fixture
def session_factory(settings: Settings) -> Iterator[sessionmaker[Session]]:
    settings.ensure_data_dir()
    run_migrations(settings.database_url)
    engine = create_db_engine(settings.database_url)
    yield create_session_factory(engine)
    engine.dispose()


@pytest.fixture
def budget() -> ResourceBudget:
    return ResourceBudget(
        timeout_seconds=5,
        cpu_count=1,
        memory_mb=128,
        pids_limit=32,
        max_output_bytes=4096,
    )


@pytest.fixture
def redactor() -> SecretRedactor:
    return SecretRedactor()


@pytest.fixture
def audit_service(session_factory: sessionmaker[Session], redactor: SecretRedactor) -> AuditService:
    return AuditService(session_factory, redactor=redactor)


@pytest.fixture
def artifact_store(settings: Settings) -> ArtifactStore:
    return ArtifactStore(settings.artifact_store_dir)


@pytest.fixture
def intake_service(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    redactor: SecretRedactor,
) -> ArtifactIntakeService:
    return ArtifactIntakeService(
        session_factory,
        store=artifact_store,
        audit=audit_service,
        settings=settings,
        redactor=redactor,
    )


@pytest.fixture
def local_backend(
    settings: Settings, tmp_path: Path, redactor: SecretRedactor
) -> LocalSubprocessBackend:
    return LocalSubprocessBackend(
        settings.allowed_executables,
        workspace_root=tmp_path / "execution-workspaces",
        redactor=redactor,
    )


@pytest.fixture
def sentinel_service(
    settings: Settings,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    audit_service: AuditService,
    local_backend: LocalSubprocessBackend,
    redactor: SecretRedactor,
) -> SentinelService:
    return SentinelService(
        session_factory,
        store=artifact_store,
        audit=audit_service,
        backend=local_backend,
        settings=settings,
        redactor=redactor,
    )
