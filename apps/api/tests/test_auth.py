from collections.abc import Callable

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.rbac import Role
from app.models import AuditEvent, User, UserSession
from tests.conftest import API, PASSWORD, LoggedIn, totp_now


def _events(db: Session, action: str) -> list[AuditEvent]:
    return list(db.scalars(select(AuditEvent).where(AuditEvent.action == action)))


def test_login_client_user_after_mfa_is_authenticated(make_org, make_user, login) -> None:
    # R34 (Sprint 06.4): client users pass MFA too (fixture-enrolled authenticator).
    user = make_user(make_org(), Role.CLIENT_USER)
    s: LoggedIn = login(user)
    assert s.body["status"] == "authenticated"
    assert s.body["csrf_token"] == s.client.cookies.get("ca_csrf")
    me = s.get("/users/me")
    assert me.status_code == 200
    assert me.json()["email"] == user.email
    assert me.json()["memberships"][0]["role"] == "client_user"


def test_session_cookie_flags(client: TestClient, make_org, make_user) -> None:
    user = make_user(make_org(), Role.CLIENT_USER)
    r = client.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
    cookies = r.headers.get_list("set-cookie")
    session_cookie = next(c for c in cookies if c.startswith("ca_session="))
    csrf_cookie = next(c for c in cookies if c.startswith("ca_csrf="))
    assert "HttpOnly" in session_cookie and "SameSite=lax" in session_cookie
    assert "HttpOnly" not in csrf_cookie


def test_session_token_stored_hashed(client: TestClient, db: Session, make_org, make_user) -> None:
    user = make_user(make_org(), Role.CLIENT_USER)
    client.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
    token = client.cookies.get("ca_session")
    stored = db.scalar(select(UserSession).where(UserSession.user_id == user.id))
    assert (
        stored is not None and token and stored.token_hash != token and len(stored.token_hash) == 64
    )


def test_invalid_password_is_rejected_and_logged(
    client: TestClient, db: Session, make_user
) -> None:
    user = make_user()
    r = client.post(f"{API}/auth/login", json={"email": user.email, "password": "wrong"})
    assert r.status_code == 401
    events = [e for e in _events(db, "auth.login") if e.outcome == "failure"]
    assert events and events[-1].actor_user_id == user.id


def test_account_lockout_after_repeated_failures(
    client: TestClient, db: Session, make_user
) -> None:
    user = make_user()
    for _ in range(5):
        client.post(f"{API}/auth/login", json={"email": user.email, "password": "wrong"})
    r = client.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
    # R35 (Sprint 06.4): a blocked sign-in answers exactly like a wrong password, so
    # the block does not reveal that the account exists; the owner is told by email.
    # R42 (Sprint 06.5): what is blocked is this source (account + IP), not the account:
    # the right password is refused from here, the account itself is not locked.
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "auth.invalid_credentials"
    assert _events(db, "auth.source_locked")
    db.refresh(user)
    assert user.locked_until is None


def test_login_rate_limit(client: TestClient) -> None:
    codes = [
        client.post(
            f"{API}/auth/login", json={"email": "x@example.com", "password": "bad"}
        ).status_code
        for _ in range(11)
    ]
    assert codes[-1] == 429


def test_disabled_account_cannot_login(client: TestClient, db: Session, make_user) -> None:
    user = make_user()
    user.is_active = False
    db.flush()
    r = client.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 403


def test_unauthenticated_access_rejected(client: TestClient) -> None:
    r = client.get(f"{API}/users/me")
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "auth.not_authenticated"


def test_privileged_user_must_enroll_mfa(make_org, make_user, login, db: Session) -> None:
    user = make_user(make_org(), Role.CLIENT_ADMIN, mfa=False)
    s: LoggedIn = login(user)
    assert s.body["status"] == "mfa_enrollment_required"
    blocked = s.get("/users/me")
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "auth.mfa_enrollment_required"

    start = s.post("/auth/mfa/enroll/start")
    assert start.status_code == 200
    secret = start.json()["secret"]
    assert start.json()["otpauth_uri"].startswith("otpauth://totp/")

    bad = s.post("/auth/mfa/enroll/confirm", json={"code": "000000"})
    assert bad.status_code == 401

    old_session = s.client.cookies.get("ca_session")
    ok = s.post("/auth/mfa/enroll/confirm", json={"code": totp_now(secret)})
    assert ok.status_code == 200, ok.text
    assert len(ok.json()["recovery_codes"]) == 10
    assert s.client.cookies.get("ca_session") != old_session  # rotated
    assert s.get("/users/me").status_code == 200
    db.refresh(user)
    assert (
        user.mfa_enabled and user.mfa_secret_encrypted and secret not in user.mfa_secret_encrypted
    )
    assert _events(db, "auth.mfa_enabled")


def test_mfa_verify_flow_and_replay_protection(make_org, make_user, login) -> None:
    secret = pyotp.random_base32()
    user = make_user(make_org(), Role.CLIENT_ADMIN, mfa_secret=secret)
    s: LoggedIn = login(user)
    assert s.body["status"] == "mfa_required"
    assert s.get("/users/me").json()["error"]["code"] == "auth.mfa_required"
    code = totp_now(secret)
    r = s.post("/auth/mfa/verify", json={"code": code})
    assert r.status_code == 200 and r.json()["status"] == "authenticated"
    assert s.get("/users/me").status_code == 200

    s2: LoggedIn = login(user)  # new session, same code must not be accepted again
    assert s2.post("/auth/mfa/verify", json={"code": code}).status_code == 401


def test_recovery_code_single_use(make_org, make_user, login, client: TestClient) -> None:
    user = make_user(make_org(), Role.CLIENT_ADMIN, mfa=False)
    s: LoggedIn = login(user)
    secret = s.post("/auth/mfa/enroll/start").json()["secret"]
    codes = s.post("/auth/mfa/enroll/confirm", json={"code": totp_now(secret)}).json()[
        "recovery_codes"
    ]
    client.cookies.clear()

    s = login(user)
    assert s.post("/auth/mfa/verify", json={"code": codes[0]}).status_code == 200
    client.cookies.clear()
    s = login(user)
    assert s.post("/auth/mfa/verify", json={"code": codes[0]}).status_code == 401


def test_csrf_token_required_for_unsafe_methods(make_org, make_user, login) -> None:
    user = make_user(make_org(), Role.CLIENT_USER)
    s: LoggedIn = login(user)
    r = s.client.patch(f"{API}/users/me", json={"locale": "en"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "auth.csrf_failed"
    r = s.client.patch(f"{API}/users/me", json={"locale": "en"}, headers={"X-CSRF-Token": "forged"})
    assert r.status_code == 403
    assert s.patch("/users/me", json={"locale": "en"}).status_code == 200


def test_foreign_origin_rejected(client: TestClient, make_user) -> None:
    user = make_user()
    r = client.post(
        f"{API}/auth/login",
        json={"email": user.email, "password": PASSWORD},
        headers={"Origin": "https://evil.example"},
    )
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "auth.origin_rejected"


def test_logout_revokes_session(make_org, make_user, login, client: TestClient) -> None:
    user = make_user(make_org(), Role.CLIENT_USER)
    s: LoggedIn = login(user)
    token = client.cookies.get("ca_session")
    assert s.post("/auth/logout").status_code == 204
    client.cookies.set("ca_session", token)
    assert client.get(f"{API}/users/me").status_code == 401


def test_language_preference_persisted(make_org, make_user, login, db: Session) -> None:
    user = make_user(make_org(), Role.CLIENT_USER)
    s: LoggedIn = login(user)
    r = s.patch("/users/me", json={"locale": "en"})
    assert r.json()["locale"] == "en"
    assert db.get(User, user.id).locale == "en"  # type: ignore[union-attr]
    assert s.patch("/users/me", json={"locale": "de"}).status_code == 422


def test_password_change_enforces_policy_and_revokes_other_sessions(
    make_org, make_user, login, app, db: Session
) -> None:
    user = make_user(make_org(), Role.CLIENT_USER)
    other = TestClient(app)
    other.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
    s: LoggedIn = login(user)

    weak = s.post(
        "/auth/password/change", json={"current_password": PASSWORD, "new_password": "short"}
    )
    assert weak.status_code == 422
    assert weak.json()["error"]["fields"][0]["code"] == "validation.password.too_short"

    wrong = s.post(
        "/auth/password/change",
        json={"current_password": "nope", "new_password": "N3w-Strong-Passw0rd"},
    )
    assert wrong.status_code == 400

    ok = s.post(
        "/auth/password/change",
        json={"current_password": PASSWORD, "new_password": "N3w-Strong-Passw0rd"},
    )
    assert ok.status_code == 204
    assert other.get(f"{API}/users/me").status_code == 401
    assert s.get("/users/me").status_code == 200


def test_timeout_settings_validated() -> None:
    import pytest
    from pydantic import ValidationError

    from app.core.config import Settings

    with pytest.raises(ValidationError):
        Settings(session_idle_timeout_minutes=1)


def test_production_refuses_insecure_defaults() -> None:
    import pytest
    from pydantic import ValidationError

    from app.core.config import Settings

    with pytest.raises(ValidationError):
        Settings(environment="production")


Factory = Callable[..., object]


def test_every_recovery_code_is_usable(make_org, make_user, login, client: TestClient) -> None:
    user = make_user(make_org(), Role.CLIENT_ADMIN, mfa=False)
    s: LoggedIn = login(user)
    secret = s.post("/auth/mfa/enroll/start").json()["secret"]
    codes = s.post("/auth/mfa/enroll/confirm", json={"code": totp_now(secret)}).json()[
        "recovery_codes"
    ]
    for code in codes[:4]:  # MFA endpoint allows 5 attempts/minute per user
        client.cookies.clear()
        s = login(user)
        assert s.post("/auth/mfa/verify", json={"code": code.lower()}).status_code == 200, code
