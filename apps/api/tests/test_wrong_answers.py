"""Sprint 22 — an open session is not enough: replacing the authenticator asks for a code
(R132), guessing ends the session (R133), an account without a password can replace its
authenticator (R134), and a new one ends a change of address that waits (R135)."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.accounts import WRONG_ANSWERS
from app.core.config import get_settings
from app.core.rate_limit import get_rate_limiter
from app.db.base import utcnow
from app.models import AuditEvent, User, UserSession
from app.services import recovery_codes
from tests.conftest import PASSWORD, LoggedIn, totp_now
from tests.test_account_changes import mails  # noqa: F401
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_data_export import code_for
from tests.test_own_account import Mails, ask, follow, refusal, token_in

REPLACE = "/auth/mfa/replace"


def confirm_new(s: LoggedIn, secret: str) -> Any:
    get_rate_limiter().reset()
    return s.post("/auth/mfa/enroll/confirm", json={"code": totp_now(secret)})


def recovered(db: Session, session_for: Any, user: User) -> LoggedIn:
    """Signed in without the device."""
    code = recovery_codes.renew(db, user.id)[0]
    db.commit()
    s: LoggedIn = session_for(user, verify_mfa=False)
    assert s.post("/auth/mfa/verify", json={"code": code}).status_code == 200
    return s


def events(db: Session, user: User, action: str) -> list[AuditEvent]:
    return list(
        db.scalars(
            select(AuditEvent).where(
                AuditEvent.actor_user_id == user.id, AuditEvent.action == action
            )
        )
    )


# --- R132 ----------------------------------------------------------------------------------


def test_the_password_alone_does_not_replace_the_authenticator(
    eng: Engagement,  # noqa: F811
    db: Session,
) -> None:
    me = eng.client_user
    before = me.user.mfa_secret_encrypted
    assert refusal(me.post(REPLACE, json={"current_password": PASSWORD})) == (
        400,
        "auth.code_needed",
    )
    r = me.post(REPLACE, json={"current_password": PASSWORD, "code": "000000"})
    assert refusal(r) == (400, "auth.mfa_invalid_code")
    r = me.post(REPLACE, json={"code": code_for(db, me.user)})
    assert refusal(r) == (400, "auth.current_password_invalid")
    db.refresh(me.user)
    assert me.user.mfa_pending_secret_encrypted is None  # nothing began
    # A confirmation without a beginning is refused as before.
    assert me.post("/auth/mfa/enroll/confirm", json={"code": "123456"}).status_code == 400

    r = me.post(REPLACE, json={"current_password": PASSWORD, "code": code_for(db, me.user)})
    assert r.status_code == 200, r.text
    assert confirm_new(me, r.json()["secret"]).status_code == 200
    db.refresh(me.user)
    assert me.user.mfa_secret_encrypted != before


def test_after_a_recovery_code_the_sign_in_counts_for_a_while(
    eng: Engagement,  # noqa: F811
    db: Session,
    session_for: Any,
) -> None:
    s = recovered(db, session_for, eng.client_user.user)
    # Not for anything else: a recovery code is a way back in, not a second proof.
    r = s.post("/users/me/recovery-codes", json={"password": PASSWORD, "code": None})
    assert r.status_code == 422
    assert refusal(s.post(REPLACE, json={"current_password": "x"})) == (
        400,
        "auth.current_password_invalid",
    )
    assert s.post(REPLACE, json={"current_password": PASSWORD}).status_code == 200

    token = db.scalar(
        select(UserSession.id)
        .where(UserSession.user_id == s.user.id, UserSession.revoked_at.is_(None))
        .order_by(UserSession.created_at.desc())
    )
    db.execute(
        update(UserSession)
        .where(UserSession.id == token)
        .values(created_at=utcnow() - timedelta(minutes=16))
    )
    db.commit()
    r = s.post(REPLACE, json={"current_password": PASSWORD})
    assert refusal(r) == (400, "auth.code_needed")


# --- R133 ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "body"),
    [
        (REPLACE, {"current_password": "x", "code": "000000"}),
        (REPLACE, {"current_password": PASSWORD, "code": "000000"}),
        ("/auth/password/change", {"current_password": "x", "new_password": "Other-Horse-77!"}),
        ("/users/me/recovery-codes", {"password": "x", "code": "000000"}),
        ("/users/me/recovery-codes", {"password": PASSWORD, "code": "000000"}),
    ],
)
def test_guessing_ends_the_session(
    eng: Engagement,  # noqa: F811
    db: Session,
    session_for: Any,
    monkeypatch: pytest.MonkeyPatch,
    mails: Mails,  # noqa: F811
    path: str,
    body: dict[str, str],
) -> None:
    monkeypatch.setattr(get_settings(), "mfa_rate_limit_per_minute", 1000)
    user = eng.client_user.user
    other = session_for(user)
    assert other.get("/users/me").status_code == 200
    s: LoggedIn = session_for(user)
    for _ in range(WRONG_ANSWERS - 1):
        assert s.post(path, json=body).status_code == 400
    assert s.get("/users/me").status_code == 200
    assert refusal(s.post(path, json=body)) == (401, "auth.session_ended")
    assert s.get("/users/me").status_code == 401
    # The others stay, and the account is not locked.
    assert other.get("/users/me").status_code == 200
    db.refresh(user)
    assert user.locked_until is None
    ended = events(db, user, "auth.session_ended")
    assert [e.details for e in ended] == [{"reason": "wrong_answers"}]
    assert [m[0] for m in mails if m[1] == "session_ended"] == [user.email]


def test_wrong_answers_add_up_over_pages_and_a_right_one_starts_again(
    eng: Engagement,  # noqa: F811
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(get_settings(), "mfa_rate_limit_per_minute", 1000)
    me = eng.client_user
    wrong = [
        ("/auth/password/change", {"current_password": "x", "new_password": "Other-Horse-77!"}),
        (REPLACE, {"current_password": "x", "code": "000000"}),
        ("/users/me/recovery-codes", {"password": "x", "code": "000000"}),
        ("/users/me/recovery-codes", {"password": PASSWORD, "code": "000000"}),
    ]
    for path, body in wrong:
        assert me.post(path, json=body).status_code == 400
    right = {"password": PASSWORD, "code": code_for(db, me.user)}
    assert me.post("/users/me/recovery-codes", json=right).status_code == 200
    for path, body in wrong:
        assert me.post(path, json=body).status_code == 400
    assert me.post(wrong[0][0], json=wrong[0][1]).status_code == 401


def test_a_session_that_ended_gives_no_more_guesses(
    eng: Engagement,  # noqa: F811
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Requests already on their way when the session ends are refused before the password
    is looked at, the right one included."""
    from app.api import deps

    me = eng.client_user
    db.execute(
        update(UserSession).where(UserSession.user_id == me.user.id).values(revoked_at=utcnow())
    )
    db.commit()
    real = deps.load_active_session

    def as_before(session: Session, token: str) -> Any:
        found = real(session, token)
        return found or session.scalar(
            select(UserSession)
            .where(UserSession.user_id == me.user.id)
            .order_by(UserSession.created_at.desc())
        )

    monkeypatch.setattr(deps, "load_active_session", as_before)
    body = {"current_password": PASSWORD, "new_password": "Other-Horse-77!"}
    assert refusal(me.post("/auth/password/change", json=body)) == (401, "auth.session_expired")
    body = {"password": PASSWORD, "code": code_for(db, me.user)}
    r = me.post("/users/me/recovery-codes", json=body)
    assert refusal(r) == (401, "auth.session_expired")


# --- R134 ----------------------------------------------------------------------------------


def test_an_account_without_a_password_replaces_its_authenticator(
    eng: Engagement,  # noqa: F811
    db: Session,
    session_for: Any,
) -> None:
    me = eng.client_user
    lost = recovered(db, session_for, me.user)
    me.user.password_hash = None
    db.commit()
    assert refusal(me.post(REPLACE, json={})) == (400, "auth.code_needed")
    r = me.post(REPLACE, json={"code": code_for(db, me.user)})
    assert r.status_code == 200, r.text
    # And when the device is gone, after a recovery code.
    r = lost.post(REPLACE, json={})
    assert r.status_code == 200, r.text
    assert confirm_new(lost, r.json()["secret"]).status_code == 200


# --- R135 ----------------------------------------------------------------------------------


def test_a_new_authenticator_ends_a_change_of_address(
    eng: Engagement,  # noqa: F811
    db: Session,
    client: TestClient,
    mails: Mails,  # noqa: F811
) -> None:
    me = eng.client_user
    assert ask(db, me).status_code == 201
    link = token_in(mails, "email_change_confirm")
    get_rate_limiter().reset()
    r = me.post(REPLACE, json={"current_password": PASSWORD, "code": code_for(db, me.user)})
    assert confirm_new(me, r.json()["secret"]).status_code == 200
    assert me.get("/users/me/security").json()["email_change"] is None
    assert refusal(follow(client, "confirm", link)) == (400, "auth.token_invalid")
    ended = events(db, me.user, "user.email_change_withdraw")
    assert [e.details for e in ended] == [{"reason": "authenticator_replaced"}]
