"""Sprint 15 — replacing CA_ENCRYPTION_KEY: two keys at once, re-encryption, limits."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from cryptography.fernet import Fernet
from pydantic import SecretStr, ValidationError
from sqlalchemy import Connection, inspect, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app import cli
from app.core import crypto
from app.core.config import get_settings
from app.models import AuditEvent, SsoConnection
from app.services import encryption
from tests.conftest import OWNER, RUNTIME, owner_role, totp_now
from tests.sso_helpers import company, idp, settings_body  # noqa: F401
from tests.test_key_hardening import _prod_settings

SWITCH = "SET LOCAL cyberaudit.reencrypt = 'on'"
Keys = Callable[..., None]


@pytest.fixture
def keys(monkeypatch: pytest.MonkeyPatch) -> Iterator[Keys]:
    """``keys(current, *previous)`` restarts the application with other keys."""

    def use(current: str, *previous: str) -> None:
        settings = get_settings()
        monkeypatch.setattr(settings, "encryption_key", SecretStr(current))
        monkeypatch.setattr(settings, "encryption_previous_keys", SecretStr(",".join(previous)))
        crypto._keys.cache_clear()

    yield use
    monkeypatch.undo()
    crypto._keys.cache_clear()


class OneConnection:
    """The command opens its own transactions; here they are savepoints of the test's."""

    def __init__(self, conn: Connection) -> None:
        self.conn = conn
        self.batches = 0
        self.stop_after: int | None = None

    @contextmanager
    def begin(self) -> Iterator[Connection]:
        if self.stop_after is not None and self.batches >= self.stop_after:
            raise KeyboardInterrupt
        self.batches += 1
        with self.conn.begin_nested():
            yield self.conn
            self.conn.execute(text("SET LOCAL cyberaudit.reencrypt = 'off'"))
        self.conn.execute(text(f'SET ROLE "{RUNTIME}"'))


@pytest.fixture
def engine(connection: Connection, db: Session) -> Any:
    return OneConnection(connection)


OLD, NEW, THIRD = (Fernet.generate_key().decode() for _ in range(3))


def test_every_encrypted_column_is_covered(connection: Connection) -> None:
    schema = inspect(connection)
    found = {
        (table, c["name"])
        for table in schema.get_table_names()
        for c in schema.get_columns(table)
        if c["name"].endswith("_encrypted")
    }
    assert found == set(encryption.TARGETS)


def test_two_keys_read_and_one_writes(keys: Keys) -> None:
    keys(OLD)
    token = crypto.encrypt("JBSWY3DPEHPK3PXP")
    keys(NEW, OLD)
    assert crypto.decrypt(token) == "JBSWY3DPEHPK3PXP" and not crypto.is_current(token)
    moved = crypto.refresh(token)
    assert moved != token and crypto.is_current(moved) and crypto.refresh(moved) == moved
    keys(NEW)
    assert crypto.decrypt(moved) == "JBSWY3DPEHPK3PXP"
    with pytest.raises(ValueError, match="Unable to decrypt"):
        crypto.decrypt(token)


def test_people_keep_signing_in_through_a_replacement(  # type: ignore[no-untyped-def]
    db: Session, engine, keys: Keys, make_user, session_for, capsys
) -> None:
    keys(OLD)
    users = [make_user() for _ in range(5)]
    keys(NEW, OLD)
    session_for(users[0])  # not moved yet: the earlier key still opens it
    db.expire_all()
    before = {u.id: (u.mfa_secret_encrypted, u.updated_at) for u in users}
    status = encryption.status(engine)
    assert status["users.mfa_secret_encrypted"].earlier == 5 and not encryption.finished(status)

    result = encryption.reencrypt(engine, batch=2)
    assert result["users.mfa_secret_encrypted"].replaced == 5 and encryption.finished(result)
    db.expire_all()
    for u in users:
        assert u.mfa_secret_encrypted != before[u.id][0] and u.updated_at == before[u.id][1]
    again = encryption.reencrypt(engine, batch=2)["users.mfa_secret_encrypted"]
    assert (again.replaced, again.current) == (0, 5)
    log = db.scalars(select(AuditEvent).where(AuditEvent.action == "encryption.reencrypted")).all()
    assert [e.details["users.mfa_secret_encrypted"]["replaced"] for e in log] == [5, 0]

    keys(NEW)  # the earlier key is gone
    for u in users:
        session_for(u)


def test_it_can_be_stopped_and_repeated(db: Session, engine, keys: Keys, make_user) -> None:  # type: ignore[no-untyped-def]
    keys(OLD)
    for _ in range(5):
        make_user()
    keys(NEW, OLD)
    engine.stop_after = 2
    with pytest.raises(KeyboardInterrupt):
        encryption.reencrypt(engine, batch=2)
    engine.stop_after = None
    left = encryption.status(engine)["users.mfa_secret_encrypted"]
    assert (left.current, left.earlier) == (4, 1)
    assert encryption.reencrypt(engine)["users.mfa_secret_encrypted"].replaced == 1


def test_a_value_no_key_opens_is_reported_and_left_alone(  # type: ignore[no-untyped-def]
    db: Session, engine, keys: Keys, make_user, monkeypatch, capsys
) -> None:
    keys(THIRD)
    lost = make_user()
    kept = lost.mfa_secret_encrypted
    keys(OLD)
    make_user()
    keys(NEW, OLD)
    monkeypatch.setattr("app.db.session.get_engine", lambda: engine)
    with pytest.raises(SystemExit) as stop:
        cli.main(["crypto-reencrypt"])
    assert stop.value.code == 1
    out = capsys.readouterr().out
    assert "users.mfa_secret_encrypted: 1 current, 0 need an earlier key, 1 unreadable" in out
    assert "do not remove the earlier keys" in out
    db.expire_all()
    assert lost.mfa_secret_encrypted == kept
    for secret in (OLD, NEW, THIRD, kept):
        assert secret not in out
    # With the lost key found again, the command finishes.
    keys(NEW, OLD, THIRD)
    cli.main(["crypto-reencrypt"])
    cli.main(["crypto-status"])
    assert "OK: every value uses the current key" in capsys.readouterr().out


def test_an_authenticator_started_before_ends_under_the_new_key(  # type: ignore[no-untyped-def]
    db: Session, keys: Keys, make_user, session_for
) -> None:
    keys(OLD)
    user = make_user(mfa=False)
    s = session_for(user)
    secret = s.post("/auth/mfa/enroll/start").json()["secret"]
    keys(NEW, OLD)
    r = s.post("/auth/mfa/enroll/confirm", json={"code": totp_now(secret)})
    assert r.status_code == 200, r.text
    db.expire_all()
    assert crypto.is_current(user.mfa_secret_encrypted)


# --------------------------------------------------------------- the secret of a connection


@pytest.fixture
def firm(db, app, idp, make_org, make_user, session_for, keys):  # type: ignore[no-untyped-def]  # noqa: F811
    from app.core.rbac import OrganizationKind

    keys(OLD)
    return company(db, app, idp, make_org, make_user, session_for, OrganizationKind.PROVIDER)


def test_an_approved_connection_moves_and_nothing_else_changes(  # type: ignore[no-untyped-def]
    firm, db: Session, engine, keys: Keys
) -> None:
    row = db.scalar(select(SsoConnection))
    columns = [c.key for c in SsoConnection.__table__.columns]
    before = {c: getattr(row, c) for c in columns}
    keys(NEW, OLD)
    assert encryption.reencrypt(engine)["sso_connections.client_secret_encrypted"].replaced == 1
    db.expire_all()
    after = {c: getattr(row, c) for c in columns}
    assert {c for c in columns if before[c] != after[c]} == {"client_secret_encrypted"}
    keys(NEW)
    # A new draft reuses the secret that was not typed again, and the provider accepts it.
    body = settings_body(firm.idp)
    del body["client_secret"]
    assert firm.author.post(f"{firm.path}/draft", json=body).status_code == 201
    assert firm.test().endswith("test=ok")


def test_a_copied_secret_never_needs_the_earlier_key(firm, db: Session, keys: Keys) -> None:  # type: ignore[no-untyped-def]
    keys(NEW, OLD)
    body = settings_body(firm.idp)
    del body["client_secret"]
    assert firm.author.post(f"{firm.path}/draft", json=body).status_code == 201
    draft = db.scalar(select(SsoConnection).where(SsoConnection.status == "DRAFT"))
    assert draft is not None and crypto.is_current(draft.client_secret_encrypted)


def refused(db: Session, sql: str, **params: Any) -> str:
    nested = db.begin_nested()
    with pytest.raises(DBAPIError) as exc:
        db.execute(text(sql), params)
    nested.rollback()
    return str(exc.value.orig)


def test_the_database_accepts_it_only_from_the_owner_that_asks(firm, db: Session) -> None:  # type: ignore[no-untyped-def]
    change = "UPDATE sso_connections SET client_secret_encrypted = 'other'"
    # The role of the API, even if it asks.
    db.execute(text(SWITCH))
    assert "secret of an approved connection" in refused(db, change)
    db.execute(text("SET LOCAL cyberaudit.reencrypt = 'off'"))
    with owner_role(db):
        assert db.scalar(text("SELECT current_user")) == OWNER
        assert "secret of an approved connection" in refused(db, change)  # did not ask
        db.execute(text(SWITCH))
        assert "frozen" in refused(db, f"{change}, issuer = 'https://other.example'")
        assert "frozen" in refused(db, f"{change}, sso_required = NOT sso_required")
        refused(db, "UPDATE sso_connections SET client_secret_encrypted = NULL")
        db.execute(text(change))
        db.execute(text("SET LOCAL cyberaudit.reencrypt = 'off'"))


# ---------------------------------------------------------------------------- configuration


@pytest.mark.parametrize(
    ("previous", "message"),
    [
        ("not-a-key-but-secret-anyway", "32-byte keys"),
        (f"{OLD},short-secret-value-here", "32-byte keys"),
    ],
)
def test_production_checks_the_earlier_keys(previous: str, message: str) -> None:
    with pytest.raises(ValidationError) as exc:
        _prod_settings(encryption_previous_keys=previous)
    assert message in str(exc.value)
    assert previous not in str(exc.value) and OLD not in str(exc.value)


def test_production_refuses_a_repeated_or_shared_key() -> None:
    assert _prod_settings(encryption_previous_keys=f"{OLD}, {THIRD}").environment == "production"
    with pytest.raises(ValidationError, match="repeats"):
        _prod_settings(encryption_key=OLD, encryption_previous_keys=OLD)
    with pytest.raises(ValidationError, match="reuses the value"):
        _prod_settings(encryption_previous_keys=OLD, storage_encryption_key=OLD)
