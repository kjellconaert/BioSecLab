from __future__ import annotations

from sqlalchemy.orm import Session, sessionmaker

from bioseclab.core.audit import AuditService
from bioseclab.core.redaction import REDACTED
from bioseclab.domain import AuditAction
from bioseclab.persistence.repositories import AuditEventRepository


def test_audit_events_append_in_order_across_actions(
    session_factory: sessionmaker[Session],
) -> None:
    audit = AuditService(session_factory)
    actions = [
        AuditAction.ARTIFACT_INTAKE,
        AuditAction.ANALYSIS,
        AuditAction.POLICY_EVALUATION,
        AuditAction.APPROVAL,
        AuditAction.EXPORT,
        AuditAction.PLUGIN_CHANGE,
        AuditAction.CONFIGURATION_CHANGE,
    ]
    for index, action in enumerate(actions):
        event = audit.record(
            action=action,
            actor="tester",
            entity_type="artifact",
            entity_id=f"a{index}",
            details={"index": index},
        )
        assert event.sequence == index + 1
        assert event.actor == "tester"

    events = audit.list_events(limit=100)
    assert len(events) == len(actions)
    assert [event.action for event in events] == actions
    assert [event.sequence for event in events] == list(range(1, len(actions) + 1))

    later = audit.list_events(limit=100, after_sequence=5)
    assert [event.sequence for event in later] == [6, 7]


def test_audit_redacts_secrets_before_storage(session_factory: sessionmaker[Session]) -> None:
    audit = AuditService(session_factory)
    event = audit.record(
        action=AuditAction.PLUGIN_CHANGE,
        actor="tester",
        details={
            "plugin_id": "example",
            "access_token": "super-secret-token",
            "nested": {"password": "hunter2", "note": "token=inline-secret"},
        },
    )
    assert event.details["access_token"] == REDACTED
    nested = event.details["nested"]
    assert isinstance(nested, dict)
    assert nested["password"] == REDACTED
    assert "inline-secret" not in str(nested)
    stored = audit.list_events(limit=10)
    text = str([item.model_dump(mode="json") for item in stored])
    for secret in ("super-secret-token", "hunter2", "inline-secret"):
        assert secret not in text


def test_audit_repository_is_append_only_by_interface() -> None:
    assert not hasattr(AuditEventRepository, "update")
    assert not hasattr(AuditEventRepository, "delete")
