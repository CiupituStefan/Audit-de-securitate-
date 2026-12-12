"""Sprint 06.2 (R27): the database integrity watchdog sees changes to the protected
objects (triggers, functions, grants, role attributes) made with administrative
credentials, which the privilege model itself cannot prevent."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app import worker
from app.db import integrity
from app.models import AuditEvent
from tests.conftest import RUNTIME, owner_role, test_role_names

ROLES = list(test_role_names().all())


def _baseline(db: Session) -> str:
    with owner_role(db):
        return integrity.record_baseline(db.connection(), ROLES, "test")


def test_no_baseline_is_not_ok(db: Session) -> None:
    result = integrity.check(db.connection(), ROLES)
    if result.baseline_id is None:
        assert not result.ok and result.drift == ["no baseline recorded"]


def test_unchanged_database_matches(db: Session) -> None:
    value = _baseline(db)
    result = integrity.check(db.connection(), ROLES)  # as the runtime role
    assert result.ok and result.live_digest == value


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (
            "ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete",
            "triggers: changed audit_events.audit_events_no_update_delete (enabled: 'O' -> 'D')",
        ),
        ("DROP TRIGGER audit_events_no_truncate ON audit_events", "triggers: removed audit_events"),
        (f'GRANT DELETE ON audit_events TO "{RUNTIME}"', "tables: changed audit_events (acl"),
        ("ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY", "tables: changed audit_events (rls"),
        (
            "CREATE FUNCTION public.ca_watchdog_probe() RETURNS int LANGUAGE sql AS 'SELECT 1'",
            "functions: added ca_watchdog_probe()",
        ),
    ],
)
def test_changes_are_reported(db: Session, change: str, expected: str) -> None:
    _baseline(db)
    with owner_role(db):
        db.execute(text(change))
    result = integrity.check(db.connection(), ROLES)
    assert not result.ok
    assert any(line.startswith(expected) for line in result.drift), result.drift


def test_replaced_function_body_is_reported(db: Session) -> None:
    name = db.scalar(
        text(
            "SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n "
            "ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.prorettype = "
            "'trigger'::regtype ORDER BY 1 LIMIT 1"
        )
    )
    assert name
    _baseline(db)
    src = db.scalar(
        text("SELECT prosrc FROM pg_proc WHERE oid = CAST(:n AS regprocedure)"), {"n": name}
    )
    with owner_role(db):
        db.execute(
            text(
                f"CREATE OR REPLACE FUNCTION {name} RETURNS trigger LANGUAGE plpgsql AS "
                "$f$ BEGIN RETURN NEW; END $f$"
            )
        )
    drift = integrity.check(db.connection(), ROLES).drift
    assert any(line.startswith(f"functions: changed {name} (body_md5") for line in drift), drift
    assert src  # the original body was there


def test_role_attribute_change_is_reported(db: Session) -> None:
    _baseline(db)
    worker_role = test_role_names().worker
    # The test administrator (CREATEROLE) changes the role; the check runs as runtime.
    db.execute(text("RESET ROLE"))
    db.execute(text(f'ALTER ROLE "{worker_role}" CREATEDB'))
    db.execute(text(f'SET ROLE "{RUNTIME}"'))
    try:
        drift = integrity.check(db.connection(), ROLES).drift
    finally:
        db.execute(text("RESET ROLE"))
        db.execute(text(f'ALTER ROLE "{worker_role}" NOCREATEDB'))
        db.execute(text(f'SET ROLE "{RUNTIME}"'))
    assert any(f"roles: changed {worker_role} (createdb: False -> True)" in d for d in drift), drift


def test_runtime_cannot_write_or_erase_baselines(db: Session) -> None:
    _baseline(db)
    for sql in (
        "INSERT INTO db_integrity_baselines (id, digest, objects, recorded_by) "
        "VALUES (gen_random_uuid(), repeat('0', 64), '{}', 'x')",
        "UPDATE db_integrity_baselines SET digest = repeat('0', 64)",
        "DELETE FROM db_integrity_baselines",
    ):
        with pytest.raises(Exception, match="permission denied"), db.begin_nested():
            db.execute(text(sql))
    # Not even the owner rewrites a recorded baseline (append-only).
    with owner_role(db), pytest.raises(Exception, match="append-only"), db.begin_nested():
        db.execute(text("UPDATE db_integrity_baselines SET digest = repeat('0', 64)"))


def test_watchdog_task_alerts_on_drift(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    _baseline(db)

    @contextmanager
    def session() -> Iterator[Session]:
        yield db

    import app.db.session as session_module

    monkeypatch.setattr(session_module, "get_sessionmaker", lambda: session)
    out: dict[str, Any] = worker.db_integrity_watchdog()
    assert out["ok"] is True
    with owner_role(db):
        db.execute(text("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete"))
    seen: list[str] = []
    monkeypatch.setattr(worker.logger, "critical", lambda msg, *a, **kw: seen.append(msg % a))
    out = worker.db_integrity_watchdog()
    assert out["ok"] is False and out["drift"]
    assert seen and "database integrity drift" in seen[0]
    db.flush()
    event = db.scalar(select(AuditEvent).where(AuditEvent.action == "db.integrity_drift"))
    assert event is not None and event.outcome == "failure"
    assert "audit_events_no_update_delete" in str(event.details["drift"])


def test_create_platform_admin_refuses_an_address_the_login_form_refuses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sprint 06.2 pilot finding: the CLI created admin@pilot.cyberaudit.test, which
    the login form (EmailStr) rejects, so that administrator could never sign in."""
    from app import cli

    monkeypatch.setenv("CA_BOOTSTRAP_PASSWORD", "Correct-Horse-42!")
    with pytest.raises(SystemExit, match="Invalid email address"):
        cli.main(["create-platform-admin", "--email", "admin@pilot.example.test", "--name", "X"])
