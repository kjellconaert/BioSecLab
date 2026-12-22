"""Secure local artifact intake: immutable quarantine copy, digest, and audit record."""

from __future__ import annotations

import unicodedata
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

from pydantic import JsonValue
from sqlalchemy.orm import Session, sessionmaker

from bioseclab.config import Settings
from bioseclab.core.audit import AuditService
from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import Artifact, AuditAction, cas_storage_key, utc_now
from bioseclab.errors import ConflictError, NotFoundError
from bioseclab.modules.sentinel.errors import ArtifactStoreError, IntakeSourceError
from bioseclab.modules.sentinel.store import ArtifactStore
from bioseclab.persistence.database import session_scope
from bioseclab.persistence.repositories import ArtifactRepository

INTAKE_VERSION = "1.0"
_UNSAFE_FILENAME_CHARS = set('/\\<>:"|?*')


def sanitize_display_filename(raw_name: str) -> str:
    """Return a bounded, printable display name. It is never used as a storage path."""
    basename = raw_name.replace("\\", "/").rsplit("/", 1)[-1]
    name = unicodedata.normalize("NFKC", basename).replace("\x00", "")
    cleaned_chars: list[str] = []
    for character in name:
        category = unicodedata.category(character)
        if character in _UNSAFE_FILENAME_CHARS or category.startswith("C"):
            cleaned_chars.append("_")
        else:
            cleaned_chars.append(character)
    cleaned = "".join(cleaned_chars).strip().rstrip(". ")
    if cleaned in ("", ".", ".."):
        cleaned = "unnamed"
    if len(cleaned) > 512:
        stem, dot, suffix = cleaned.rpartition(".")
        if dot and len(suffix) <= 32:
            cleaned = f"{stem[: 512 - len(suffix) - 1]}.{suffix}"
        else:
            cleaned = cleaned[:512]
    return cleaned


def artifact_id_for_digest(sha256: str) -> str:
    return f"artifact-{sha256[:32]}"


class ArtifactIntakeService:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        store: ArtifactStore,
        audit: AuditService,
        settings: Settings,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._store = store
        self._audit = audit
        self._settings = settings
        self._redactor = redactor or SecretRedactor()

    def intake_file(
        self,
        source_path: Path,
        *,
        source: str = "local_file",
        context: Mapping[str, Any] | None = None,
        actor: str = "local-operator",
    ) -> Artifact:
        path = Path(source_path)
        if not str(path).strip():
            raise IntakeSourceError("A source file path is required.")
        raw_name = path.name
        display_name = sanitize_display_filename(raw_name)
        stored = self._store.ingest(path, max_bytes=self._settings.intake_max_bytes)
        artifact_id = artifact_id_for_digest(stored.sha256)
        now = utc_now()
        safe_source = self._redactor.redact_text(source or "local_file")[:256]
        safe_context = cast(
            "dict[str, JsonValue]",
            self._redactor.redact_mapping(context or {}),
        )
        metadata: dict[str, JsonValue] = {
            "intake_version": INTAKE_VERSION,
            "source": safe_source,
            "context": safe_context,
            "received_at": now.isoformat(),
            "size_limit_bytes": self._settings.intake_max_bytes,
            "storage_namespace": stored.namespace.value,
            "filename_sanitized": display_name != raw_name,
        }
        with session_scope(self._session_factory) as session:
            repository = ArtifactRepository(session)
            existing = repository.get(artifact_id)
            if existing is not None:
                if existing.sha256 != stored.sha256:
                    raise ConflictError("Artifact ID collision with a different digest.")
                artifact = existing
                deduplicated = True
            else:
                try:
                    artifact = repository.add(
                        Artifact(
                            artifact_id=artifact_id,
                            sha256=stored.sha256,
                            size_bytes=stored.size_bytes,
                            original_filename=display_name,
                            detected_type=None,
                            storage_namespace=stored.namespace,
                            storage_key=cas_storage_key(stored.sha256),
                            created_at=now,
                            metadata=metadata,
                        )
                    )
                except Exception as exc:
                    raise ArtifactStoreError("Could not persist artifact intake record.") from exc
                deduplicated = stored.deduplicated
        self._audit.record(
            action=AuditAction.ARTIFACT_INTAKE,
            actor=actor,
            entity_type="artifact",
            entity_id=artifact.artifact_id,
            details={
                "sha256": artifact.sha256,
                "size_bytes": artifact.size_bytes,
                "deduplicated": deduplicated,
                "source": safe_source,
            },
        )
        return artifact

    def get_artifact(self, artifact_id: str) -> Artifact:
        with session_scope(self._session_factory) as session:
            artifact = ArtifactRepository(session).get(artifact_id)
        if artifact is None:
            raise NotFoundError(f"Artifact '{artifact_id}' was not found.")
        return artifact

    def list_artifacts(self, *, limit: int = 100, offset: int = 0) -> list[Artifact]:
        with session_scope(self._session_factory) as session:
            return ArtifactRepository(session).list(limit=limit, offset=offset)
