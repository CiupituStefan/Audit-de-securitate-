"""Sprint 06.4 (R35): protection of sign-in and account recovery.

* answers never reveal whether an account exists or is locked;
* limits per IP *and* per identity (account, address, token), so spreading an attack
  over many IPs does not help, while an office behind one NAT can still sign in;
* progressive lockout (15, 30, 60 ... min) with a security e-mail;
* wrong MFA codes capped per hour: the cap revokes the sessions and locks the account;
* administrator MFA resets have their own budget.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import TokenPurpose
from app.core.rate_limit import get_rate_limiter
from app.core.rbac import Role
from app.db.base import utcnow
from app.models import AuditEvent, User, UserSession
from app.services import account_tokens
from app.services.account_protection import lockout_minutes_for
from tests.conftest import PASSWORD, LoggedIn, totp_now

API = "/api/v1"


@pytest.fixture
def mails(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str, str]]:
    sent: list[tuple[str, str, str]] = []

    def capture(to: str, subject: str, body: str, template: str = "generic") -> None:
        sent.append((to, template, body))

    monkeypatch.setattr("app.services.notifications._enqueue_email", capture)
    return sent


def _from(app: Any, ip: str) -> TestClient:
    return TestClient(app, base_url="http://testserver", client=(ip, 50000))


def _login(c: TestClient, email: str, password: str) -> Any:
    return c.post(f"{API}/auth/login", json={"email": email, "password": password})


def test_unknown_locked_and_wrong_password_answer_alike(app, make_user, db: Session) -> None:
    user = make_user()
    c = _from(app, "198.51.100.10")
    wrong = _login(c, user.email, "wrong-password-1")
    unknown = _login(c, "nobody-here@example.com", "wrong-password-1")
    user.locked_until = utcnow() + timedelta(minutes=10)
    db.flush()
    locked_right_password = _login(c, user.email, PASSWORD)
    for r in (wrong, unknown, locked_right_password):
        assert r.status_code == 401
        assert r.json()["error"]["code"] == "auth.invalid_credentials"
    assert wrong.json() == unknown.json() == locked_right_password.json()
    reasons = db.scalars(
        select(AuditEvent.details).where(
            AuditEvent.action == "auth.login", AuditEvent.actor_email == user.email
        )
    ).all()
    assert {"reason": "locked"} in reasons  # the audit log still tells the truth


def test_unknown_address_costs_a_password_hash(app, monkeypatch: pytest.MonkeyPatch) -> None:
    import app.api.routes.auth as auth_routes

    calls: list[object] = []
    real = auth_routes.verify_password

    def spy(password: str, password_hash: str | None) -> bool:
        calls.append(password_hash)
        return real(password, password_hash)

    monkeypatch.setattr(auth_routes, "verify_password", spy)
    r = _login(_from(app, "198.51.100.11"), "unknown-user@example.com", "whatever-123")
    assert r.status_code == 401
    assert calls == [None]  # hashed against the dummy hash: no timing difference


def test_progressive_lockout_and_security_mail(app, make_user, db: Session, mails) -> None:
    user = make_user()
    c = _from(app, "198.51.100.12")
    for _ in range(5):
        assert _login(c, user.email, "wrong-password").status_code == 401
    db.refresh(user)
    assert user.locked_until is not None
    first = user.locked_until - utcnow()
    assert timedelta(minutes=14) < first <= timedelta(minutes=15)
    assert [m[1] for m in mails] == ["account_locked"]
    assert "15" in mails[0][2]
    # Lock expires; five more wrong passwords within 24 h -> twice as long.
    user.locked_until = utcnow() - timedelta(seconds=1)
    db.flush()
    get_rate_limiter().reset()  # per-minute address budget only; the lockout counter
    get_rate_limiter().incr(f"lockouts:{user.id}", 86400)  # survives in Redis (24 h)
    for _ in range(5):
        _login(c, user.email, "wrong-password")
    db.refresh(user)
    assert user.locked_until - utcnow() > timedelta(minutes=29)
    events = db.scalars(
        select(AuditEvent.details).where(
            AuditEvent.action == "auth.account_locked", AuditEvent.actor_user_id == user.id
        )
    ).all()
    assert [e["minutes"] for e in events] == [15, 30]
    assert [e["reason"] for e in events] == ["failed_logins", "failed_logins"]


def test_backoff_schedule_is_capped() -> None:
    assert [lockout_minutes_for(n) for n in (1, 2, 3, 4)] == [15, 30, 60, 120]
    assert lockout_minutes_for(20) == 1440


def test_attack_spread_over_many_ips_is_still_limited_per_account(app, make_user) -> None:
    user = make_user()
    statuses = [
        _login(_from(app, f"203.0.113.{i}"), user.email, f"guess-{i}").status_code
        for i in range(1, 21)
    ]
    # 5 wrong passwords lock the account; the address budget (10/min) then refuses
    # whatever the IP: at most 10 attempts reach the password check per minute.
    assert statuses[:10] == [401] * 10
    assert set(statuses[10:]) == {429}


def test_office_behind_one_nat_can_sign_in(app, make_user) -> None:
    users = [make_user() for _ in range(40)]
    c = _from(app, "192.0.2.50")
    results = [_login(c, u.email, PASSWORD).status_code for u in users]
    assert results == [200] * 40  # 40 colleagues in one minute from one IP


def test_one_ip_cannot_spray_unlimited_accounts(app, make_user) -> None:
    c = _from(app, "192.0.2.66")
    statuses = [_login(c, f"spray-{i}@example.com", "Winter2026!").status_code for i in range(70)]
    assert statuses[:60] == [401] * 60
    assert set(statuses[60:]) == {429}


def _enrolled_session(app: Any, make_user: Any, ip: str, role: Role | None = None):  # type: ignore[no-untyped-def]
    secret = pyotp.random_base32()
    user = make_user(mfa_secret=secret)
    c = _from(app, ip)
    assert _login(c, user.email, PASSWORD).json()["status"] == "mfa_required"
    return user, secret, c


def _csrf(c: TestClient) -> dict[str, str]:
    return {"X-CSRF-Token": c.cookies.get("ca_csrf") or ""}


def test_wrong_mfa_codes_lock_the_account(app, make_user, db: Session, mails) -> None:
    user, secret, c = _enrolled_session(app, make_user, "198.51.100.20")
    # A second, fully authenticated session elsewhere is closed by the lockout too.
    other = _from(app, "198.51.100.21")
    _login(other, user.email, PASSWORD)
    other.post(f"{API}/auth/mfa/verify", json={"code": totp_now(secret)}, headers=_csrf(other))
    assert other.get(f"{API}/auth/session").json()["status"] == "authenticated"
    bad = "000000" if totp_now(secret) != "000000" else "111111"
    get_rate_limiter().reset()  # the second device's verification used per-minute budget
    codes = []
    for i in range(10):
        if i and i % 5 == 0:
            get_rate_limiter().reset()  # skip the per-minute wait; failures are kept below
            for _ in range(i):
                get_rate_limiter().incr(f"mfa_fail:{user.id}", 3600)
        r = c.post(f"{API}/auth/mfa/verify", json={"code": bad}, headers=_csrf(c))
        codes.append(r.status_code)
    assert codes == [401] * 10
    db.refresh(user)
    assert user.locked_until is not None and user.locked_until > utcnow()
    # Every session revoked: neither the partial one nor the other device can continue.
    assert (
        c.post(
            f"{API}/auth/mfa/verify", json={"code": totp_now(secret)}, headers=_csrf(c)
        ).status_code
        == 401
    )
    assert other.get(f"{API}/auth/session").status_code == 401
    live = db.scalars(
        select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
    ).all()
    assert live == []
    assert "account_locked" in [m[1] for m in mails]
    ev = db.scalars(
        select(AuditEvent.details).where(
            AuditEvent.action == "auth.account_locked", AuditEvent.actor_user_id == user.id
        )
    ).one()
    assert ev["reason"] == "mfa_failures" and ev["sessions_revoked"] >= 2


def test_mfa_codes_limited_per_minute_and_per_ip(app, make_user) -> None:
    _user, secret, c = _enrolled_session(app, make_user, "198.51.100.30")
    bad = "000000" if totp_now(secret) != "000000" else "111111"
    statuses = [
        c.post(f"{API}/auth/mfa/verify", json={"code": bad}, headers=_csrf(c)).status_code
        for _ in range(7)
    ]
    assert statuses[:5] == [401] * 5 and set(statuses[5:]) == {429}
    # Many users' MFA attempts from one IP: capped by the IP budget (30/min).
    get_rate_limiter().reset()
    ip = "198.51.100.31"
    seen = []
    for _ in range(8):
        _u, s, cl = _enrolled_session(app, make_user, ip)
        b = "000000" if totp_now(s) != "000000" else "111111"
        for _ in range(4):
            seen.append(
                cl.post(f"{API}/auth/mfa/verify", json={"code": b}, headers=_csrf(cl)).status_code
            )
    assert seen.count(401) == 30 and seen.count(429) == 2


def test_legitimate_typo_does_not_hurt(app, make_user, db: Session, mails) -> None:
    """Two password typos and one wrong MFA code: signed in, nothing locked, no mail."""
    secret = pyotp.random_base32()
    user = make_user(mfa_secret=secret)
    c = _from(app, "198.51.100.40")
    assert _login(c, user.email, "typo-1").status_code == 401
    assert _login(c, user.email, "typo-2").status_code == 401
    assert _login(c, user.email, PASSWORD).json()["status"] == "mfa_required"
    bad = "000000" if totp_now(secret) != "000000" else "111111"
    assert c.post(f"{API}/auth/mfa/verify", json={"code": bad}, headers=_csrf(c)).status_code == 401
    r = c.post(f"{API}/auth/mfa/verify", json={"code": totp_now(secret)}, headers=_csrf(c))
    assert r.json()["status"] == "authenticated"
    db.refresh(user)
    assert user.locked_until is None and user.failed_login_count == 0
    assert mails == []


def test_reset_token_is_limited_per_token_across_ips(app, make_user, db: Session) -> None:
    user = make_user()
    token = account_tokens.issue(db, user, TokenPurpose.PASSWORD_RESET)
    db.flush()
    statuses = []
    for i in range(7):
        c = _from(app, f"203.0.113.{100 + i}")
        statuses.append(
            c.post(
                f"{API}/auth/password/reset",
                json={"token": token + "x", "new_password": "N3w-Passw0rd-long!"},
            ).status_code
        )
    assert statuses[:5] == [400] * 5 and set(statuses[5:]) == {429}


def test_forgot_password_does_not_reveal_accounts(app, make_user) -> None:
    user = make_user()
    c = _from(app, "203.0.113.150")
    known = c.post(f"{API}/auth/password/forgot", json={"email": user.email})
    unknown = c.post(f"{API}/auth/password/forgot", json={"email": "ghost-user@example.com"})
    assert known.status_code == unknown.status_code == 202
    assert known.content == unknown.content == b""


def test_admin_mfa_resets_have_their_own_budget(
    app, make_user, make_org, db: Session, monkeypatch: pytest.MonkeyPatch, mails
) -> None:
    monkeypatch.setattr(
        "app.api.ratelimit.get_settings", lambda: _with(rate_limit_mfa_reset_per_hour=2)
    )
    secret = pyotp.random_base32()
    admin = make_user(platform_admin=True, mfa_secret=secret)
    c = _from(app, "198.51.100.60")
    _login(c, admin.email, PASSWORD)
    c.post(f"{API}/auth/mfa/verify", json={"code": totp_now(secret)}, headers=_csrf(c))
    targets = [
        make_user(make_org(), Role.CLIENT_USER, mfa_secret=pyotp.random_base32()) for _ in range(3)
    ]
    statuses = [
        c.post(
            f"{API}/admin/users/{t.id}/mfa-reset",
            json={"reason": "Pilot test: identity verified by call-back"},
            headers=_csrf(c),
        ).status_code
        for t in targets
    ]
    assert statuses == [200, 200, 429]
    db.refresh(targets[2])
    assert targets[2].mfa_enabled  # the refused reset changed nothing


def _with(**overrides: Any):  # type: ignore[no-untyped-def]
    from app.core.config import get_settings

    return get_settings().model_copy(update=overrides)


def test_client_user_must_enrol_mfa(app, make_user, make_org) -> None:
    """R34: no role is exempt, client users included."""
    for role in (Role.CLIENT_USER, Role.CLIENT_ADMIN, Role.AUDITOR, Role.LEAD_AUDITOR):
        user: User = make_user(make_org(), role, mfa=False)
        c = _from(app, "198.51.100.70")
        r = _login(c, user.email, PASSWORD)
        assert r.json()["status"] == "mfa_enrollment_required", role
        assert c.get(f"{API}/audits").status_code == 403
        assert c.get(f"{API}/auth/session").json()["status"] == "mfa_enrollment_required"


def test_user_without_membership_must_enrol_mfa(app, make_user) -> None:
    user = make_user(mfa=False)
    r = _login(_from(app, "198.51.100.71"), user.email, PASSWORD)
    assert r.json()["status"] == "mfa_enrollment_required"


def test_client_enrolment_gives_recovery_codes_single_use(app, make_user, make_org, mails) -> None:
    user = make_user(make_org(), Role.CLIENT_USER, mfa=False)
    c = _from(app, "198.51.100.72")
    _login(c, user.email, PASSWORD)
    start = c.post(f"{API}/auth/mfa/enroll/start", headers=_csrf(c)).json()
    codes = c.post(
        f"{API}/auth/mfa/enroll/confirm", json={"code": totp_now(start["secret"])}, headers=_csrf(c)
    ).json()["recovery_codes"]
    assert len(codes) == 10
    assert "mfa_enabled" in [m[1] for m in mails]
    d = _from(app, "198.51.100.73")
    _login(d, user.email, PASSWORD)
    assert (
        d.post(f"{API}/auth/mfa/verify", json={"code": codes[0]}, headers=_csrf(d)).status_code
        == 200
    )
    e = _from(app, "198.51.100.74")
    _login(e, user.email, PASSWORD)
    assert (
        e.post(f"{API}/auth/mfa/verify", json={"code": codes[0]}, headers=_csrf(e)).status_code
        == 401
    )
    assert isinstance(LoggedIn, type)
