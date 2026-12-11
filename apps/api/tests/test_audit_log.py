import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.services.audit import record_event
from tests.conftest import owner_role


def test_audit_log_is_append_only(db: Session) -> None:
    event = record_event(db, action="test.event", outcome="success")
    db.flush()
    statements = (
        text("UPDATE audit_events SET action = 'tampered' WHERE id = :id"),
        text("DELETE FROM audit_events WHERE id = :id"),
        text("TRUNCATE audit_events"),
    )
    # Sprint 06.1: the runtime role has no privilege for any of them ...
    for stmt in statements:
        nested = db.begin_nested()
        with pytest.raises(DBAPIError, match="permission denied"):
            db.execute(stmt, {"id": event.id})
        nested.rollback()
    # ... and the trigger refuses them even for the owner.
    with owner_role(db):
        for stmt in statements:
            nested = db.begin_nested()
            with pytest.raises(DBAPIError, match="append-only"):
                db.execute(stmt, {"id": event.id})
            nested.rollback()


def test_audit_outcome_constraint(db: Session) -> None:
    nested = db.begin_nested()
    with pytest.raises(DBAPIError):
        db.execute(
            text(
                "INSERT INTO audit_events (action, outcome, details) "
                "VALUES ('x', 'maybe', '{}'::jsonb)"
            )
        )
    nested.rollback()
