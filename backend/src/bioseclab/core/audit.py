"""Append-only audit service. Never stores raw secrets."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any, cast

from pydantic import JsonValue
from sqlalchemy.orm import Session, sessionmaker

from bioseclab.core.redaction import SecretRedactor
from bioseclab.domain import AuditAction, AuditEvent, new_id, utc_now
from bioseclab.persistence.database import session_scope
from bioseclab.persistence.repositories import AuditEventRepository


class AuditService:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._redactor = redactor or SecretRedactor()

    def record(
        self,
        *,
        action: AuditAction,
        actor: str,
        entity_type: str | None = None,
        entity_id: str | None = None,
        details: Mapping[str, Any] | None = None,
        occurred_at: datetime | None = None,
    ) -> AuditEvent:
        redacted = cast("dict[str, JsonValue]", self._redactor.redact_mapping(details))
        event = AuditEvent(
            audit_event_id=new_id(),
            action=action,
            actor=actor,
            entity_type=entity_type,
            entity_id=entity_id,
            occurred_at=occurred_at or utc_now(),
            details=redacted,
        )
        with session_scope(self._session_factory) as session:
            return AuditEventRepository(session).append(event)

    def list_events(self, *, limit: int = 100, after_sequence: int = 0) -> list[AuditEvent]:
        with session_scope(self._session_factory) as session:
            return AuditEventRepository(session).list_events(
                limit=limit, after_sequence=after_sequence
            )
