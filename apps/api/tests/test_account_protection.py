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
from app.core.rate_limit import MemoryRateLimiter, get_rate_limiter
from app.core.rbac import Role
from app.db.base import utcnow
from app.models import AuditEvent, User, UserSession
from app.services import account_tokens
from app.services.account_protection import lockout_minutes_for, source_of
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
    """Sprint 06.5 (R42): the progressive block applies to the source (account + IP)."""
    user = make_user()
    c = _from(app, "198.51.100.12")
    for _ in range(5):
        assert _login(c, user.email, "wrong-password").status_code == 401
    # Blocked: even the right password is refused from this address.
    assert _login(c, user.email, PASSWORD).status_code == 401
    assert [m[1] for m in mails] == ["login_source_blocked"]
    assert "15" in mails[0][2]
    # Block expires; five more wrong passwords within 24 h -> twice as long.
    limiter = get_rate_limiter()
    assert isinstance(limiter, MemoryRateLimiter)
    limiter.clear_flags()  # the 15 min block has expired
    limiter.reset()  # per-minute budgets and the 1 h failure window
    limiter.incr(f"src_lockouts:{user.id}:198.51.100.12", 86400)  # kept 24 h in Redis
    limiter.incr(f"src_lock_mail:{user.id}", 86400)
    for _ in range(5):
        _login(c, user.email, "wrong-password")
    events = db.scalars(
        select(AuditEvent.details)
        .where(AuditEvent.action == "auth.source_locked", AuditEvent.actor_user_id == user.id)
        .order_by(AuditEvent.id)  # without it PostgreSQL may return them in any order
    ).all()
    assert [e["minutes"] for e in events] == [15, 30]
    assert [m[1] for m in mails] == ["login_source_blocked"]  # one e-mail per day
    db.refresh(user)
    assert user.locked_until is None  # the account itself is never locked by passwords


def test_backoff_schedule_is_capped() -> None:
    assert [lockout_minutes_for(n) for n in (1, 2, 3, 4)] == [15, 30, 60, 120]
    assert lockout_minutes_for(20) == 1440


def test_attack_spread_over_many_ips_is_still_limited_per_account(app, make_user) -> None:
    user = make_user()
    statuses = [
        _login(_from(app, f"203.0.113.{i}"), user.email, f"guess-{i}").status_code
        for i in range(1, 21)
    ]
    # The address budget (10/min, unknown sources) refuses whatever the IP: at most 10
    # attempts reach the password check per minute.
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


# --- Sprint 06.5 (R42): no denial of service through lockout ------------------------


def _signed_in_from(app: Any, make_user: Any, ip: str):  # type: ignore[no-untyped-def]
    """A user who completed a sign-in with MFA from ``ip`` (a known source)."""
    secret = pyotp.random_base32()
    user = make_user(mfa_secret=secret)
    c = _from(app, ip)
    assert _login(c, user.email, PASSWORD).json()["status"] == "mfa_required"
    r = c.post(f"{API}/auth/mfa/verify", json={"code": totp_now(secret)}, headers=_csrf(c))
    assert r.status_code == 200 and r.json()["status"] == "authenticated"
    return user, c


def test_attacker_cannot_lock_out_the_owner(app, make_user, db: Session) -> None:
    user, owner = _signed_in_from(app, make_user, "192.0.2.10")
    attacker = _from(app, "203.0.113.66")
    for _ in range(7):
        assert _login(attacker, user.email, "guess-guess").status_code == 401
    # The attacker's source is blocked, even with the right password ...
    assert _login(attacker, user.email, PASSWORD).status_code == 401
    # ... the owner signs in from their usual network and from a new one.
    assert _login(_from(app, "192.0.2.10"), user.email, PASSWORD).status_code == 200
    assert _login(_from(app, "198.51.100.77"), user.email, PASSWORD).status_code == 200
    assert owner.get(f"{API}/auth/session").json()["status"] == "authenticated"
    db.refresh(user)
    assert user.locked_until is None
    reasons = db.scalars(
        select(AuditEvent.details).where(
            AuditEvent.action == "auth.login",
            AuditEvent.actor_user_id == user.id,
            AuditEvent.outcome == "denied",
        )
    ).all()
    assert {"reason": "source_locked"} in reasons


def test_distributed_attack_keeps_known_sources_working(app, make_user, db: Session, mails) -> None:
    user, owner = _signed_in_from(app, make_user, "192.0.2.20")
    limiter = get_rate_limiter()
    statuses = []
    for i in range(1, 25):  # 24 guesses from 24 addresses (budgets reset: > 1 minute)
        if i % 9 == 0:
            limiter.reset()
            for _ in range(i - 1):  # the failure window is one hour: keep its count
                limiter.incr(f"login_fail_acct:{user.id}", 3600)
        statuses.append(_login(_from(app, f"203.0.113.{i}"), user.email, f"g-{i}").status_code)
    assert set(statuses) == {401}
    detected = db.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "auth.distributed_attack_detected",
            AuditEvent.actor_user_id == user.id,
        )
    ).all()
    assert len(detected) == 1  # once, not per attempt
    assert "login_attack_detected" in [m[1] for m in mails]
    limiter.reset()
    # Attack mode: a new source is refused even with the right password, answering like
    # a wrong password; the known source signs in; the open session is untouched.
    new_source = _login(_from(app, "198.51.100.200"), user.email, PASSWORD)
    wrong = _login(_from(app, "198.51.100.201"), user.email, "still-wrong")
    assert new_source.status_code == wrong.status_code == 401
    assert new_source.json() == wrong.json()
    assert _login(_from(app, "192.0.2.20"), user.email, PASSWORD).status_code == 200
    assert owner.get(f"{API}/auth/session").json()["status"] == "authenticated"
    db.refresh(user)
    assert user.locked_until is None


def test_flooding_the_address_does_not_throttle_known_sources(app, make_user) -> None:
    user, _ = _signed_in_from(app, make_user, "192.0.2.30")
    flood = [
        _login(_from(app, f"203.0.113.{100 + i}"), user.email, "x-wrong").status_code
        for i in range(12)
    ]
    assert 429 in flood  # the shared address budget is exhausted for unknown sources
    assert _login(_from(app, "192.0.2.30"), user.email, PASSWORD).status_code == 200


def test_password_reset_is_the_recovery_path_in_attack_mode(app, make_user, db: Session) -> None:
    user = make_user()
    limiter = get_rate_limiter()
    limiter.set_flag(f"attack:{user.id}", 3600)  # attack mode in force
    phone = _from(app, "198.51.100.90")  # new network: refused
    assert _login(phone, user.email, PASSWORD).status_code == 401
    token = account_tokens.issue(db, user, TokenPurpose.PASSWORD_RESET)
    db.flush()
    r = phone.post(
        f"{API}/auth/password/reset",
        json={"token": token, "new_password": "N3w-Passw0rd-long!"},
    )
    assert r.status_code == 204
    # The e-mail link proved the owner: this network is now trusted (MFA still asked).
    assert _login(phone, user.email, "N3w-Passw0rd-long!").json()["status"] == "mfa_required"


def test_sources_are_per_ipv4_address_and_per_ipv6_64() -> None:
    assert source_of("192.0.2.7") == "192.0.2.7"
    assert source_of("2001:db8:1:2:aaaa::1") == source_of("2001:db8:1:2:bbbb::9")
    assert source_of("2001:db8:1:2::1") != source_of("2001:db8:1:3::1")
    assert source_of("::ffff:192.0.2.7") == "192.0.2.7"
    assert source_of(None) == source_of("not-an-ip") == "unknown"


def test_rotating_inside_an_ipv6_64_does_not_reset_the_block(app, make_user) -> None:
    user = make_user()
    for i in range(5):
        _login(_from(app, f"2001:db8:5:6::{i + 1}"), user.email, "wrong-wrong")
    assert _login(_from(app, "2001:db8:5:6::ffff"), user.email, PASSWORD).status_code == 401
    assert _login(_from(app, "2001:db8:5:7::1"), user.email, PASSWORD).status_code == 200


def test_brute_force_from_one_source_stays_capped(app, make_user, db: Session) -> None:
    """The brute-force protection is kept: from one source, 5 guesses per block."""
    user = make_user()
    c = _from(app, "203.0.113.200")
    checked = [_login(c, user.email, "guess-again").status_code for _ in range(10)]
    assert set(checked) == {401}
    outcomes = db.scalars(
        select(AuditEvent.outcome).where(
            AuditEvent.action == "auth.login", AuditEvent.actor_user_id == user.id
        )
    ).all()
    # Only the first 5 reached the password check; the rest were refused as blocked.
    assert outcomes.count("failure") == 5 and outcomes.count("denied") == 5
