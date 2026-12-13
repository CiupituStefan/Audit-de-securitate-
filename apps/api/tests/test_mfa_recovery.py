"""Sprint 06.3: recovery after the loss of an MFA device.

1. Self-service: sign in with a single-use recovery code, then replace the
   authenticator (password again); the old one stays valid until the new one is
   confirmed, old recovery codes and other sessions are invalidated.
2. Last resort (authenticator and recovery codes lost): a platform administrator resets
   MFA after an out-of-band identity check. Audited with the reason; never on oneself;
   the user can do nothing but enroll again (no permanent bypass).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.rate_limit import get_rate_limiter
from app.core.rbac import Role
from app.models import AuditEvent, MfaRecoveryCode, User, UserSession
from tests.conftest import LoggedIn, totp_now


@pytest.fixture
def mails(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str, str]]:
    sent: list[tuple[str, str, str]] = []

    def capture(to: str, subject: str, body: str, template: str = "generic") -> None:
        sent.append((to, template, body))

    monkeypatch.setattr("app.services.notifications._enqueue_email", capture)
    return sent


def _enrolled(make_org: Any, make_user: Any, session_for: Any) -> tuple[User, str, list[str]]:
    user = make_user(make_org(), Role.LEAD_AUDITOR, mfa=False)
    s: LoggedIn = session_for(user)
    secret = s.post("/auth/mfa/enroll/start").json()["secret"]
    codes = s.post("/auth/mfa/enroll/confirm", json={"code": totp_now(secret)}).json()[
        "recovery_codes"
    ]
    return user, secret, codes


def _with_code(session_for: Any, user: User, code: str) -> LoggedIn:
    s: LoggedIn = session_for(user)
    r = s.post("/auth/mfa/verify", json={"code": code})
    assert r.status_code == 200, r.text
    return s


def _next_step_code(secret: str) -> str:
    """The code of the next 30 s step (accepted: +/-1 step), unused so far."""
    totp = pyotp.TOTP(secret)
    return totp.generate_otp(totp.timecode(datetime.now(UTC)) + 1)


def _events(db: Session, action: str) -> list[AuditEvent]:
    return list(db.scalars(select(AuditEvent).where(AuditEvent.action == action)))


def test_lost_device_recovery_code_then_new_authenticator(
    make_org: Any, make_user: Any, session_for: Any, db: Session, mails: list[Any]
) -> None:
    user, old_secret, codes = _enrolled(make_org, make_user, session_for)
    other = _with_code(session_for, user, codes[-1])  # e.g. another browser

    # Device lost: sign in with a recovery code.
    s: LoggedIn = session_for(user)
    assert s.body["status"] == "mfa_required"
    assert s.post("/auth/mfa/verify", json={"code": codes[0]}).status_code == 200

    # The password is asked again; a wrong one is refused and audited.
    bad = s.post("/auth/mfa/replace", json={"current_password": "wrong"})
    assert bad.status_code == 400
    start = s.post("/auth/mfa/replace", json={"current_password": "Correct-Horse-42!"})
    assert start.status_code == 200, start.text
    new_secret = start.json()["secret"]
    assert new_secret != old_secret

    # Until confirmation the old authenticator still works (no moment without MFA).
    db.refresh(user)
    assert user.mfa_enabled
    probe = _with_code(session_for, user, _next_step_code(old_secret))
    probe.client.close()
    get_rate_limiter().reset()  # MFA attempts: 5/minute per user (a new minute)

    assert s.post("/auth/mfa/enroll/confirm", json={"code": "000000"}).status_code == 401
    ok = s.post("/auth/mfa/enroll/confirm", json={"code": totp_now(new_secret)})
    assert ok.status_code == 200, ok.text
    new_codes = ok.json()["recovery_codes"]
    assert len(new_codes) == 10 and not set(new_codes) & set(codes)
    assert s.get("/users/me").status_code == 200

    # Other sessions closed; old secret and old recovery codes refused.
    assert other.get("/auth/session").status_code == 401
    get_rate_limiter().reset()  # MFA attempts: 5/minute per user (a new minute)
    again: LoggedIn = session_for(user)
    assert again.post("/auth/mfa/verify", json={"code": codes[1]}).status_code == 401
    assert (
        again.post("/auth/mfa/verify", json={"code": pyotp.TOTP(old_secret).now()}).status_code
        == 401
    )
    assert again.post("/auth/mfa/verify", json={"code": new_codes[0]}).status_code == 200

    assert _events(db, "auth.mfa_replace_start")
    replaced = _events(db, "auth.mfa_replaced")
    assert replaced and replaced[0].details["other_sessions_revoked"] >= 1
    assert any(m[1] == "mfa_replaced" and m[0] == user.email for m in mails)


def test_replacement_needs_a_session_that_passed_mfa(
    make_org: Any, make_user: Any, session_for: Any
) -> None:
    user, _secret, _codes = _enrolled(make_org, make_user, session_for)
    s: LoggedIn = session_for(user)  # password only
    r = s.post("/auth/mfa/replace", json={"current_password": "Correct-Horse-42!"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "auth.mfa_required"
    # Enrollment cannot be restarted either, and a direct confirm is refused.
    assert s.post("/auth/mfa/enroll/start").status_code == 409
    assert s.post("/auth/mfa/enroll/confirm", json={"code": "123456"}).status_code == 409


def test_admin_reset_when_every_factor_is_lost(
    make_org: Any,
    make_user: Any,
    session_for: Any,
    db: Session,
    mails: list[Any],
) -> None:
    user, _old_secret, codes = _enrolled(make_org, make_user, session_for)
    victim_session = _with_code(session_for, user, codes[0])
    admin_secret = pyotp.random_base32()
    admin: LoggedIn = session_for(
        make_user(None, None, platform_admin=True, mfa_secret=admin_secret), admin_secret
    )

    # Not without a reason, not on oneself, not by a non-administrator.
    assert admin.post(f"/admin/users/{user.id}/mfa-reset", json={"reason": "x"}).status_code == 422
    assert (
        admin.post(
            f"/admin/users/{admin.user.id}/mfa-reset",
            json={"reason": "identity checked by video call"},
        ).status_code
        == 403
    )
    assert (
        victim_session.post(
            f"/admin/users/{user.id}/mfa-reset", json={"reason": "identity checked by video"}
        ).status_code
        == 403
    )

    reason = "Phone lost, recovery codes lost; identity checked by video call (ticket 42)"
    r = admin.post(f"/admin/users/{user.id}/mfa-reset", json={"reason": reason})
    assert r.status_code == 200, r.text
    assert r.json()["mfa_enabled"] is False
    db.expire_all()
    stored = db.get(User, user.id)
    assert stored is not None
    assert stored.mfa_secret_encrypted is None and stored.mfa_pending_secret_encrypted is None
    assert db.scalars(select(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id)).all() == []
    assert (
        db.scalars(
            select(UserSession).where(
                UserSession.user_id == user.id, UserSession.revoked_at.is_(None)
            )
        ).all()
        == []
    )
    event = _events(db, "admin.user_mfa_reset")[0]
    assert event.actor_user_id == admin.user.id and event.details["reason"] == reason
    assert any(m[1] == "mfa_reset" and m[0] == user.email for m in mails)

    # No bypass: the privileged user can only enroll a new authenticator.
    s: LoggedIn = session_for(user)
    assert s.body["status"] == "mfa_enrollment_required"
    assert s.get("/users/me").status_code == 403
    secret = s.post("/auth/mfa/enroll/start").json()["secret"]
    assert s.post("/auth/mfa/enroll/confirm", json={"code": totp_now(secret)}).status_code == 200
    assert s.get("/users/me").status_code == 200

    # A second reset of a user without MFA is refused.
    db.expire_all()
    other = make_user(make_org(), Role.CLIENT_USER, mfa=False)
    r = admin.post(f"/admin/users/{other.id}/mfa-reset", json={"reason": reason})
    assert r.status_code == 409


def test_reset_endpoint_requires_platform_admin_with_mfa(
    make_org: Any, make_user: Any, client: TestClient, login: Any
) -> None:
    admin = make_user(None, None, platform_admin=True, mfa=False)
    s: LoggedIn = login(admin)  # password only, MFA not enrolled
    target = make_user(make_org(), Role.CLIENT_USER)
    r = s.post(f"/admin/users/{target.id}/mfa-reset", json={"reason": "identity checked"})
    assert r.status_code == 403
