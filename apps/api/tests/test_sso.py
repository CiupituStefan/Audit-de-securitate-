"""Sprint 13 — single sign-on: connection, sign-in, linking and the limits of a session."""

from __future__ import annotations

import re
import uuid
from datetime import date, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from app.core.audit_domain import DomainVerificationStatus, NotificationKind
from app.core.config import Settings, get_settings
from app.core.rbac import OrganizationKind, Role
from app.core.sso import FAILURE_ALERT_THRESHOLD
from app.db.base import utcnow
from app.models import (
    AuditEvent,
    DomainVerification,
    Membership,
    Notification,
    SsoAttempt,
    SsoConnection,
    SsoEvent,
    SsoIdentity,
    User,
    UserSession,
)
from app.services import notifications, ownership
from app.services.sso import maintenance
from tests.conftest import API, PASSWORD, LoggedIn, owner_role
from tests.fake_idp import CLIENT_SECRET
from tests.sso_helpers import (
    DOMAIN,
    Company,
    begin,
    company,
    follow,
    idp,  # noqa: F401
    link,
    member,
    prove,
    settings_body,
    sso,
    sso_session,
)
from tests.test_audits import Engagement, create_audit, eng, privileged  # noqa: F401

today = date.today
FAILED = "/en/login?sso=failed"


@pytest.fixture
def make_company(db, app, idp, make_org, make_user, session_for):  # type: ignore[no-untyped-def] # noqa: F811
    def _make(kind: OrganizationKind = OrganizationKind.PROVIDER, **kw: Any) -> Company:
        return company(db, app, idp, make_org, make_user, session_for, kind, **kw)

    return _make


def reasons(db: Session, action: str = "auth.sso_login") -> list[str]:
    rows = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.action == action, AuditEvent.outcome == "failure")
        .order_by(AuditEvent.id)
    )
    return [r.details["reason"] for r in rows]


def notes(db: Session, user: User, kind: NotificationKind) -> list[Notification]:
    return list(
        db.scalars(
            select(Notification).where(Notification.user_id == user.id, Notification.kind == kind)
        )
    )


# ---------------------------------------------------------------------------
# Connection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", list(OrganizationKind))
def test_connection_is_tested_then_approved_by_a_second_administrator(
    make_company: Any, db: Session, kind: OrganizationKind
) -> None:
    c = make_company(kind, active=False)
    r = c.author.post(f"{c.path}/draft", json=settings_body(c.idp))
    assert r.status_code == 201, r.text
    draft = r.json()["draft"]
    assert (draft["number"], draft["status"], draft["can_approve"]) == (1, "DRAFT", False)
    assert r.json()["redirect_uri"].endswith("/api/v1/auth/sso/callback")
    assert r.json()["administrators"] == 2
    # Not tested yet; and never by its author.
    assert c.approve().json()["error"]["code"] == "sso.not_tested"
    sessions = db.scalar(select(func.count()).select_from(UserSession))
    assert c.test() == f"/ro/app/sso?org={c.org.id}&test=ok"
    assert db.scalar(select(func.count()).select_from(UserSession)) == sessions
    assert len(notes(db, c.approver.user, NotificationKind.SSO_APPROVAL_REQUIRED)) == 1
    r = c.approve(c.author)
    assert (r.status_code, r.json()["error"]["code"]) == (403, "sso.approver_is_author")
    r = c.approve()
    assert r.status_code == 200, r.text
    active = r.json()["active"]
    assert active["status"] == "ACTIVE" and r.json()["draft"] is None
    assert active["approved_by"]["id"] == str(c.approver.user.id)
    assert len(notes(db, c.author.user, NotificationKind.SSO_ACTIVATED)) == 1
    actions = [e["action"] for e in r.json()["history"]]
    assert sorted(actions) == ["approved", "created", "tested"]


def test_editing_makes_the_editor_the_author_and_asks_for_a_new_test(make_company: Any) -> None:
    c = make_company(active=False)
    c.author.post(f"{c.path}/draft", json=settings_body(c.idp))
    assert c.test().endswith("test=ok")
    body = settings_body(c.idp, display_name="Renamed")
    del body["client_secret"]  # the same issuer and client: the stored one stays
    stale = c.approver.put(f"{c.path}/draft", json={**body, "version": 99})
    assert stale.json()["error"]["code"] == "operations.stale_version"
    version = c.refresh()["draft"]["version"]
    r = c.approver.put(f"{c.path}/draft", json={**body, "version": version})
    assert r.status_code == 200, r.text
    assert r.json()["draft"]["tested_at"] is None
    assert r.json()["draft"]["author"]["id"] == str(c.approver.user.id)
    assert c.test().endswith("test=ok")
    # The second person is now the first author.
    assert c.approve(c.approver).json()["error"]["code"] == "sso.approver_is_author"
    assert c.approve(c.author).status_code == 200


def test_the_secret_is_never_shown_and_never_follows_a_new_issuer(
    make_company: Any,
    db: Session,
    caplog: pytest.LogCaptureFixture,
) -> None:
    c = make_company()
    row = db.scalar(select(SsoConnection).where(SsoConnection.organization_id == c.org.id))
    assert row is not None and row.client_secret_encrypted
    assert CLIENT_SECRET not in row.client_secret_encrypted
    # A new version may reuse it for the same issuer and client only: otherwise an
    # administrator could have it sent to a server of their own.
    body = settings_body(c.idp, issuer="https://idp.attacker.example")
    del body["client_secret"]
    r = c.author.post(f"{c.path}/draft", json=body)
    assert (r.status_code, r.json()["error"]["code"]) == (422, "sso.secret_required")
    body["issuer"] = c.idp.issuer
    assert c.author.post(f"{c.path}/draft", json=body).status_code == 201
    short = c.author.post(f"{c.path}/draft", json=settings_body(c.idp, client_secret="abc-xyz"))
    assert short.status_code == 422 and "abc-xyz" not in short.text
    everything = [c.author.get(c.path).text, short.text, caplog.text]
    everything += [str(e.details) for e in db.scalars(select(AuditEvent))]
    everything += [str(e.details) for e in db.scalars(select(SsoEvent))]
    everything += [str(n.params) for n in db.scalars(select(Notification))]
    assert not any(CLIENT_SECRET in s or row.client_secret_encrypted in s for s in everything)


def test_draft_settings_are_validated(make_company: Any, db: Session) -> None:
    c = make_company(active=False)

    def code(**extra: Any) -> str:
        r = c.author.post(f"{c.path}/draft", json=settings_body(c.idp, **extra))
        assert r.status_code == 422, r.text
        return str(r.json()["error"]["code"])

    assert code(domains=["gmail.com"]) == "sso.domain_public"
    assert code(domains=["team.outlook.com"]) == "sso.domain_public"
    assert code(domains=[]) == "validation.failed"
    assert code(domains=["localhost"]) == "validation.failed"
    for issuer in (
        "http://idp.example.org",
        "https://127.0.0.1",
        "https://169.254.169.254/latest",
        "https://[::1]:8443",
        "https://intranet",
        "https://user:pass@idp.example.org",
        "https://idp.example.org/?tenant=1",
        "https://idp.example.org/#x",
        "file:///etc/passwd",
    ):
        assert code(issuer=issuer) == "sso.issuer_invalid", issuer
    assert c.author.post(f"{c.path}/draft", json=settings_body(c.idp)).status_code == 201
    second = c.author.post(f"{c.path}/draft", json=settings_body(c.idp))
    assert second.json()["error"]["code"] == "sso.draft_exists"
    version = c.refresh()["draft"]["version"]
    r = c.author.post(f"{c.path}/draft/discard", json={"version": version})
    assert r.json()["draft"] is None and r.json()["previous"][0]["status"] == "DISCARDED"
    row = db.scalar(select(SsoConnection).where(SsoConnection.organization_id == c.org.id))
    assert row is not None and row.client_secret_encrypted is None


def test_domains_must_be_proven_and_belong_to_one_connection(
    make_company: Any, db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = make_company(), make_company(active=False)
    body = settings_body(b.idp, domains=["new.example"])
    assert b.author.post(f"{b.path}/draft", json=body).status_code == 201

    def try_test() -> Any:
        version = b.refresh()["draft"]["version"]
        return b.author.post(f"{b.path}/draft/test", json={"version": version})

    r = try_test()
    assert (r.status_code, r.json()["error"]["code"]) == (409, "sso.domain_not_proven")
    # The DNS proof of Sprint 03, now for provider organisations too.
    r = b.author.post(f"{b.path}/domains", json={"domain": "new.example"})
    assert r.status_code == 201, r.text
    proof = r.json()
    answer = ownership.TxtAnswer(records=[proof["record_value"]], resolver="test")
    monkeypatch.setattr(ownership, "lookup_txt", lambda name: answer)
    r = b.author.post(f"{b.path}/domains/{proof['id']}/check")
    assert r.json()["status"] == "verified"
    assert a.author.post(f"{a.path}/domains/{proof['id']}/check").status_code == 404
    assert try_test().status_code == 200
    # Both organisations proved example.com; the first connection in use keeps it.
    version = b.refresh()["draft"]["version"]
    body = settings_body(b.idp, version=version)
    assert b.author.put(f"{b.path}/draft", json=body).status_code == 200
    r = try_test()
    assert (r.status_code, r.json()["error"]["code"]) == (409, "sso.domain_taken")
    # Freed when the other one is disabled.
    assert a.author.post(f"{a.path}/disable").status_code == 200
    assert try_test().status_code == 200


def test_a_failed_test_tells_the_administrator_why(make_company: Any, db: Session) -> None:
    c = make_company(active=False)
    c.author.post(f"{c.path}/draft", json=settings_body(c.idp))
    for bad, reason in (
        ({"email": "x@other.example"}, "email_domain"),
        ({"email": None}, "email_missing"),
        ({"email_verified": False}, "email_unverified"),
        ({"aud": "another-client"}, "token_invalid"),
    ):
        assert c.test(**bad).endswith("test=failed")
        assert c.refresh()["draft"]["last_test_error"] == reason
        assert c.approve().json()["error"]["code"] == "sso.not_tested"
    c.idp.discovery = {"issuer": "https://somebody.else.example"}
    version = c.refresh()["draft"]["version"]
    r = c.author.post(f"{c.path}/draft/test", json={"version": version})
    assert (r.status_code, r.json()["error"]["code"]) == (422, "sso.reason.provider_invalid")
    assert c.refresh()["draft"]["last_test_error"] == "provider_invalid"
    c.idp.discovery = {}
    # Edited while the test was running: the result does not count.
    r = c.author.post(f"{c.path}/draft/test", json={"version": version})
    back = c.idp.authorize(r.json()["authorization_url"], c.author.user.email)
    c.author.put(f"{c.path}/draft", json=settings_body(c.idp, version=version))
    assert follow(c.author.client, back).endswith("test=failed")
    assert c.refresh()["draft"]["tested_at"] is None


def test_only_administrators_of_the_organisation(
    make_company: Any, make_user: Any, session_for: Any, make_org: Any
) -> None:
    c = make_company()
    outsider = session_for(make_user(make_org(OrganizationKind.PROVIDER), Role.ORG_ADMIN))
    lead = session_for(make_user(c.org, Role.LEAD_AUDITOR))
    root = session_for(make_user(platform_admin=True))
    for s, status in ((outsider, 404), (lead, 403), (root, 403)):
        assert s.get(c.path).status_code == status
        assert s.post(f"{c.path}/draft", json=settings_body(c.idp)).status_code == status
        for path in ("draft/approve", "draft/test", "draft/discard"):
            assert s.post(f"{c.path}/{path}", json={"version": 1}).status_code == status
        for path in ("disable", "requirement/lift"):
            assert s.post(f"{c.path}/{path}").status_code == status
        assert s.post(f"{c.path}/domains", json={"domain": "a.example"}).status_code == status


def test_a_new_version_replaces_the_old_and_keeps_links(
    make_company: Any, db: Session, app: Any, make_user: Any
) -> None:
    c = make_company()
    user = make_user(c.org, Role.AUDITOR)
    link(db, app, c.idp, user)
    s = sso_session(db, app, c.idp, user)
    c.activate(display_name="Second version", client_secret=CLIENT_SECRET)
    view = c.refresh()
    assert view["active"]["number"] == 2 and view["previous"][0]["status"] == "REPLACED"
    old = db.scalar(select(SsoConnection).where(SsoConnection.number == 1))
    assert old is not None and old.client_secret_encrypted is None
    # The same issuer and client: sessions and links go on.
    assert s.get("/users/me").status_code == 200
    assert sso_session(db, app, c.idp, user).get("/users/me").status_code == 200


def test_disabling_is_immediate_and_closes_the_sessions(
    make_company: Any, db: Session, app: Any, make_user: Any, session_for: Any
) -> None:
    c = make_company(sso_required=True)
    user = make_user(c.org, Role.AUDITOR)
    link(db, app, c.idp, user)
    s = sso_session(db, app, c.idp, user)
    waiting = TestClient(app, base_url="http://testserver")
    back = c.idp.authorize(begin(waiting, user.email), user.email)
    by_password = session_for(user)
    r = c.author.post(f"{c.path}/disable")  # one administrator is enough
    assert r.status_code == 200, r.text
    assert r.json()["active"] is None and r.json()["required"] is False
    assert s.get("/users/me").status_code == 401
    assert by_password.get(f"/organizations/{c.org.id}").status_code == 200
    assert follow(waiting, back) == FAILED  # a sign-in that had started
    assert reasons(db) == ["connection_changed"]
    r = waiting.post(f"{API}/auth/sso/start", json={"email": user.email, "locale": "en"})
    assert (r.status_code, r.json()["error"]["code"]) == (404, "sso.not_available")
    assert len(notes(db, c.approver.user, NotificationKind.SSO_DISABLED)) == 1
    assert c.author.post(f"{c.path}/disable").json()["error"]["code"] == "sso.not_active"


# ---------------------------------------------------------------------------
# Sign-in and linking
# ---------------------------------------------------------------------------


def test_the_authenticator_is_always_asked(
    make_company: Any, db: Session, app: Any, make_user: Any
) -> None:
    c = make_company()
    user = make_user(c.org, Role.AUDITOR)
    link(db, app, c.idp, user)
    client, where = sso(app, c.idp, user.email, acr="mfa", amr=["mfa", "otp"])
    assert where == "/en/mfa"
    r = client.get(f"{API}/users/me")
    assert (r.status_code, r.json()["error"]["code"]) == (403, "auth.mfa_required")
    session = client.get(f"{API}/auth/session").json()
    assert (session["status"], session["auth_method"]) == ("mfa_required", "sso")
    s = sso_session(db, app, c.idp, user)
    body = s.client.get(f"{API}/auth/session").json()
    assert body["status"] == "authenticated"
    assert body["sso_organization"]["organization_id"] == str(c.org.id)


def test_an_existing_account_confirms_the_link_once(
    make_company: Any, db: Session, app: Any, make_user: Any
) -> None:
    c = make_company()
    user = make_user(c.org, Role.AUDITOR)
    client, where = sso(app, c.idp, user.email, sub="company-user-1")
    assert where == "/en/login?sso=confirm"
    # Nothing is open, and nothing is linked, until the owner proves the account.
    assert client.get(f"{API}/auth/session").status_code == 401
    assert client.post(f"{API}/auth/sso/link").status_code == 401
    assert db.scalar(select(func.count()).select_from(SsoIdentity)) == 0
    client = link(db, app, c.idp, user, sub="company-user-1")
    assert len(notes(db, user, NotificationKind.SSO_LINKED)) == 1
    again = client.post(f"{API}/auth/sso/link", headers={"X-CSRF-Token": client.cookies["ca_csrf"]})
    assert again.json()["error"]["code"] == "sso.link_expired"

    def no_email(sub: str) -> str:
        browser = TestClient(app, base_url="http://testserver")
        return follow(browser, c.idp.authorize(begin(browser, user.email), None, sub=sub))

    # From now on the person is the ``sub``: the address may change inside the domains.
    changed = f"renamed-{uuid.uuid4().hex[:6]}@{DOMAIN}"
    assert sso(app, c.idp, changed, sub="company-user-1")[1] == "/en/mfa"
    assert no_email("company-user-1") == "/en/mfa"
    # Another company account with the person's address is not the person.
    assert sso(app, c.idp, user.email, sub="company-user-2")[1] == "/en/login?sso=confirm"
    # An address outside the domains stops the sign-in even for a linked person.
    client = TestClient(app, base_url="http://testserver")
    back = c.idp.authorize(begin(client, user.email), "me@other.example", sub="company-user-1")
    assert follow(client, back) == FAILED
    assert reasons(db) == ["email_domain"]


def test_only_the_owner_of_the_account_can_confirm(
    make_company: Any, db: Session, app: Any, make_user: Any, login: Any
) -> None:
    c = make_company()
    owner, colleague = make_user(c.org, Role.AUDITOR), make_user(c.org, Role.AUDITOR)
    client, _ = sso(app, c.idp, owner.email)
    r = client.post(f"{API}/auth/login", json={"email": colleague.email, "password": PASSWORD})
    s = LoggedIn(client, colleague, r.json())
    from tests.conftest import _auto_mfa

    # Without the authenticator the session cannot confirm anything.
    assert s.post("/auth/sso/link").status_code == 403
    _auto_mfa(db, s, colleague, None)
    assert s.get("/auth/sso/link").status_code == 404
    assert s.post("/auth/sso/link").json()["error"]["code"] == "sso.link_expired"
    assert db.scalar(select(func.count()).select_from(SsoIdentity)) == 0


def test_a_link_can_be_refused_and_expires(
    make_company: Any, db: Session, app: Any, make_user: Any
) -> None:
    from tests.conftest import _auto_mfa

    c = make_company()
    user = make_user(c.org, Role.AUDITOR)

    def waiting() -> LoggedIn:
        client, _ = sso(app, c.idp, user.email)
        r = client.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
        s = LoggedIn(client, user, r.json())
        _auto_mfa(db, s, user, None)
        return s

    s = waiting()
    r = s.get("/auth/sso/link")
    assert r.json() == {
        "organization_name": c.org.name,
        "connection_name": "Company directory",
        "company_email": user.email,
    }
    assert s.client.delete(f"{API}/auth/sso/link", headers=s.headers()).status_code == 204
    assert s.post("/auth/sso/link").status_code == 409
    s = waiting()
    db.execute(update(SsoAttempt).values(expires_at=utcnow() - timedelta(seconds=1)))
    assert s.get("/auth/sso/link").status_code == 404
    assert s.post("/auth/sso/link").status_code == 409


def test_a_pending_invitation_is_completed_without_a_password(
    make_company: Any, db: Session, app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services import account_tokens

    sent: list[str | None] = []
    monkeypatch.setattr(
        account_tokens, "send_invitation", lambda user, name, token: sent.append(token)
    )
    c = make_company()
    email = f"new-{uuid.uuid4().hex[:8]}@{DOMAIN}"
    invitation = {"email": email, "full_name": "New Person", "role": "auditor", "locale": "en"}
    r = c.author.post(f"/organizations/{c.org.id}/invitations", json=invitation)
    assert r.status_code == 201, r.text
    client, where = sso(app, c.idp, email)
    assert where == "/en/mfa"
    session = client.get(f"{API}/auth/session").json()
    assert session["status"] == "mfa_enrollment_required"
    assert session["user"]["has_password"] is False
    user = db.scalar(select(User).where(User.email == email))
    assert user is not None and user.password_hash is None
    # The link in the invitation e-mail is spent; the e-mail reset still gives a password.
    r = client.post(
        f"{API}/auth/invitations/accept", json={"token": sent[0], "new_password": PASSWORD}
    )
    assert r.status_code == 400
    # Enrolment of the authenticator keeps the session limited to the organisation.
    s = LoggedIn(client, user, session)
    secret = s.post("/auth/mfa/enroll/start").json()["secret"]
    from tests.conftest import totp_now

    assert s.post("/auth/mfa/enroll/confirm", json={"code": totp_now(secret)}).status_code == 200
    row = db.scalar(
        select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
    )
    assert row is not None and row.mfa_verified and row.sso_organization_id == c.org.id


def test_an_expired_invitation_is_not_completed(make_company: Any, db: Session, app: Any) -> None:
    c = make_company()
    email = f"late-{uuid.uuid4().hex[:8]}@{DOMAIN}"
    invitation = {"email": email, "full_name": "Late Person", "role": "auditor", "locale": "en"}
    c.author.post(f"/organizations/{c.org.id}/invitations", json=invitation)
    db.execute(text("UPDATE user_tokens SET expires_at = now() - interval '1 minute'"))
    # Falls back to proving the account, which takes a password.
    assert sso(app, c.idp, email)[1] == "/en/login?sso=confirm"


def test_who_cannot_sign_in(
    make_company: Any, db: Session, app: Any, make_user: Any, make_org: Any
) -> None:
    c = make_company()
    stranger = f"nobody-{uuid.uuid4().hex[:8]}@{DOMAIN}"
    elsewhere = make_user(make_org(OrganizationKind.PROVIDER), Role.AUDITOR)
    admin = make_user(c.org, Role.ORG_ADMIN, platform_admin=True)
    disabled, left, locked = (make_user(c.org, Role.AUDITOR) for _ in range(3))
    for u in (disabled, left, locked):
        link(db, app, c.idp, u)
    disabled.is_active = False
    locked.locked_until = utcnow() + timedelta(minutes=5)
    db.execute(update(Membership).where(Membership.user_id == left.id).values(is_active=False))
    db.flush()
    users = [disabled.email, left.email, locked.email]
    for email in (stranger, elsewhere.email, admin.email, *users):
        client, where = sso(app, c.idp, email)
        assert where == FAILED, email  # the same answer for all
        assert client.get(f"{API}/auth/session").status_code == 401
    assert reasons(db) == ["account_refused"] * 6
    assert db.scalar(select(User).where(User.email == stranger)) is None  # no account made


def test_start_reveals_the_domain_only(
    make_company: Any, client: TestClient, make_user: Any
) -> None:
    c = make_company()
    known, unknown = make_user(c.org, Role.AUDITOR).email, f"nobody@{DOMAIN}"
    answers = [
        client.post(f"{API}/auth/sso/start", json={"email": e, "locale": "en"})
        for e in (known, unknown)
    ]
    assert [a.status_code for a in answers] == [200, 200]
    assert {frozenset(a.json()) for a in answers} == {frozenset({"authorization_url"})}
    r = client.post(f"{API}/auth/sso/start", json={"email": "a@none.example", "locale": "en"})
    assert (r.status_code, r.json()["error"]["code"]) == (404, "sso.not_available")
    # A subdomain or a look-alike is another domain.
    for other in (f"a@mail.{DOMAIN}", "a@example.com.evil.example"):
        r = client.post(f"{API}/auth/sso/start", json={"email": other, "locale": "en"})
        assert r.status_code == 404


def test_an_expired_or_revoked_proof_stops_the_domain(
    make_company: Any, db: Session, app: Any, make_user: Any
) -> None:
    c = make_company()
    user = make_user(c.org, Role.AUDITOR)
    link(db, app, c.idp, user)
    client = TestClient(app, base_url="http://testserver")
    back = c.idp.authorize(begin(client, user.email), user.email)
    db.execute(
        update(DomainVerification)
        .where(DomainVerification.organization_id == c.org.id)
        .values(status=DomainVerificationStatus.REVOKED)
    )
    assert follow(client, back) == FAILED  # also for a sign-in in progress
    r = client.post(f"{API}/auth/sso/start", json={"email": user.email, "locale": "en"})
    assert r.status_code == 404
    prove(db, c.org, days=1)
    assert sso(app, c.idp, user.email)[1] == "/en/mfa"
    db.execute(
        update(DomainVerification)
        .where(DomainVerification.organization_id == c.org.id)
        .values(valid_until=utcnow() - timedelta(seconds=1))
    )
    r = client.post(f"{API}/auth/sso/start", json={"email": user.email, "locale": "en"})
    assert r.status_code == 404


def test_rate_limit(make_company: Any, app: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    c = make_company()
    monkeypatch.setattr(get_settings(), "login_ip_rate_limit_per_minute", 3)
    client = TestClient(app, base_url="http://testserver")
    codes = [
        client.post(
            f"{API}/auth/sso/start", json={"email": f"x@{DOMAIN}", "locale": "en"}
        ).status_code
        for _ in range(4)
    ]
    assert codes[-1] == 429
    # The callback answers with a page, not with an error document.
    assert follow(client, f"{API}/auth/sso/callback?state=x&code=y").endswith("sso=failed")
    assert c.idp.requests.count("/token") == 1  # only the test of the draft


# ---------------------------------------------------------------------------
# What an SSO session opens
# ---------------------------------------------------------------------------


@pytest.fixture
def two_places(make_company: Any, db: Session, eng: Engagement):  # type: ignore[no-untyped-def] # noqa: F811
    """The lead auditor of one firm is also an auditor of another, which uses SSO."""
    c = make_company()
    member(db, c.org, eng.lead.user, Role.AUDITOR)
    audit = create_audit(eng)
    aid = audit["id"]
    r = eng.lead.post(
        f"/audits/{aid}/tasks",
        json={"title": "Interview", "assignee_user_id": str(eng.lead.user.id)},
    )
    assert r.status_code == 201, r.text
    notifications.notify(
        db,
        [eng.lead.user],
        NotificationKind.AUDIT_ASSIGNED,
        dedupe_key="other-firm",
        audit_id=uuid.UUID(aid),
        params={"reference": audit["reference"], "title": "t", "role": "x"},
    )
    notifications.notify(
        db,
        [eng.lead.user],
        NotificationKind.RETENTION_APPROVAL_REQUIRED,
        dedupe_key="other-firm-policy",
        organization_id=eng.provider.id,
        params={"subject": "v1"},
    )
    from tests.conftest import _auto_mfa

    user = eng.lead.user
    client, where = sso(c.app, c.idp, user.email)
    assert where == "/en/login?sso=confirm"
    # ``eng.lead`` keeps its own authenticator secret: enrol the known one.
    from app.core import crypto
    from tests.conftest import TEST_MFA_SECRETS

    assert user.mfa_secret_encrypted is not None
    TEST_MFA_SECRETS[user.id] = crypto.decrypt(user.mfa_secret_encrypted)
    r = client.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
    s = LoggedIn(client, user, r.json())
    _auto_mfa(db, s, user, None)
    assert s.post("/auth/sso/link").status_code == 204
    return c, eng, audit, sso_session(db, c.app, c.idp, user)


def _get_routes(app: Any) -> list[str]:
    return sorted(
        {
            path
            for path, methods in app.openapi()["paths"].items()
            if "get" in methods and path.startswith(API)
        }
    )


def test_an_sso_session_never_reaches_another_organisation(two_places: Any) -> None:
    """Every GET endpoint of the API: those of the other organisation and of its audit
    answer 404, and none of the general ones mentions them."""
    c, e, audit, s = two_places
    names = {"org_id": str(e.provider.id), "audit_id": audit["id"]}
    own = {str(e.provider.id), audit["id"], audit["reference"], e.provider.name}
    scoped = general = opened = 0
    for path in _get_routes(c.app):
        wanted = set(re.findall(r"{(\w+)}", path))
        if not wanted <= set(names) | {"kind"}:
            continue
        url = path[len(API) :].format(**names, kind="lead")
        r = s.get(url)
        if r.status_code == 422:  # needs a parameter: the same for everybody
            assert e.lead.get(url).status_code == 422, url
            continue
        if path.startswith(f"{API}/admin/"):
            # Refused before the organisation is looked up: one that does not exist gets
            # the very same answer (Sprint 18, the first such routes).
            nowhere = s.get(url.replace(names["org_id"], str(uuid.uuid4())))
            assert (r.status_code, r.content) == (403, nowhere.content), url
            continue
        if wanted & set(names):
            scoped += 1
            assert r.status_code == 404, (url, r.status_code)
            opened += e.lead.get(url).status_code == 200
        else:
            general += 1
            assert r.status_code < 500, url
            assert not any(v in r.text for v in own), url
    # The check is worth something: the password session does open many of them.
    assert scoped > 40 and general > 20 and opened > 25, (scoped, general, opened)


def test_general_views_of_an_sso_session(two_places: Any) -> None:
    c, e, audit, s = two_places
    me = s.get("/users/me").json()
    assert [m["organization_id"] for m in me["memberships"]] == [str(c.org.id)]
    assert len(e.lead.get("/users/me").json()["memberships"]) == 2
    assert [o["id"] for o in s.get("/organizations").json()] == [str(c.org.id)]
    assert e.lead.get("/tasks/mine").json()["total"] == 1
    assert s.get("/tasks/mine").json()["total"] == 0
    assert audit["id"] not in s.get("/dashboards/lead").text
    seen = e.lead.get("/notifications").json()["items"]
    assert {"audit_assigned", "retention_approval_required"} <= {n["kind"] for n in seen}
    kinds = {n["kind"] for n in s.get("/notifications").json()["items"]}
    assert kinds == {"sso_linked"}
    for n in seen:
        if n["kind"] != "sso_linked":
            assert s.post(f"/notifications/{n['id']}/read").status_code == 404
    s.post("/notifications/read-all")
    assert e.lead.get("/notifications/unread-count").json()["unread"] >= 2
    # Changes are refused in the same way.
    assert s.patch(f"/audits/{audit['id']}", json={"title": "Changed"}).status_code == 404
    task = {"title": "Interview"}
    assert s.post(f"/audits/{audit['id']}/tasks", json=task).status_code == 404


def test_memberships_are_read_in_one_place() -> None:
    """Every access rule goes through ``Auth.memberships``. Reading the user's own list
    would open all the person's organisations to an SSO session."""
    from pathlib import Path

    root = Path(__file__).parent.parent / "app"
    allowed = {
        "api/deps.py": 2,  # Auth.limited, and a comment
        "api/routes/auth.py": 1,  # names of the organisations a password leaves closed
        "api/routes/organizations.py": 2,  # of the person being added, not the caller
        "services/sessions.py": 3,  # the rule itself
        "services/sso/flow.py": 1,  # recovery sign-in
    }
    found: dict[str, int] = {}
    for f in root.rglob("*.py"):
        n = len(re.findall(r"\buser\.memberships", f.read_text()))
        if n:
            found[str(f.relative_to(root))] = n
    assert found == allowed


def test_someone_who_becomes_platform_administrator_loses_the_sso_session(
    make_company: Any, db: Session, app: Any, make_user: Any
) -> None:
    c = make_company()
    user = make_user(c.org, Role.AUDITOR)
    link(db, app, c.idp, user)
    s = sso_session(db, app, c.idp, user)
    user.is_platform_admin = True
    db.flush()
    assert s.get("/users/me").status_code == 401
    assert s.get("/admin/users").status_code == 401


def test_a_deactivated_member_loses_access_at_once(
    make_company: Any, db: Session, app: Any, make_user: Any
) -> None:
    c = make_company()
    user = make_user(c.org, Role.AUDITOR)
    link(db, app, c.idp, user)
    s = sso_session(db, app, c.idp, user)
    assert s.get(f"/organizations/{c.org.id}").status_code == 200
    db.execute(update(Membership).where(Membership.user_id == user.id).values(is_active=False))
    db.expire_all()
    assert s.get(f"/organizations/{c.org.id}").status_code == 404


# ---------------------------------------------------------------------------
# "SSO required"
# ---------------------------------------------------------------------------


def test_required_closes_the_organisation_to_password_sessions(
    make_company: Any, db: Session, app: Any, make_user: Any, make_org: Any, session_for: Any
) -> None:
    c = make_company(sso_required=True)
    other = make_org(OrganizationKind.PROVIDER)
    user = make_user(c.org, Role.AUDITOR)
    member(db, other, user, Role.AUDITOR)
    s = session_for(user)
    assert s.get(f"/organizations/{c.org.id}").status_code == 404
    assert s.get(f"/organizations/{other.id}").status_code == 200
    assert s.body["sso_required"] == [
        {"organization_id": str(c.org.id), "organization_name": c.org.name}
    ]
    assert [m["organization_id"] for m in s.body["user"]["memberships"]] == [str(other.id)]
    # Linking stays possible, and then the company account opens it.
    link(db, app, c.idp, user)
    assert sso_session(db, app, c.idp, user).get(f"/organizations/{c.org.id}").status_code == 200


def test_administrators_keep_a_recovery_path_which_is_told(
    make_company: Any, db: Session, session_for: Any
) -> None:
    c = make_company(sso_required=True)
    assert notes(db, c.approver.user, NotificationKind.SSO_RECOVERY_USED) == []
    s = session_for(c.author.user)
    assert s.get(c.path).status_code == 200
    events = db.scalars(
        select(AuditEvent).where(AuditEvent.action == "auth.sso_recovery_sign_in")
    ).all()
    assert [e.actor_user_id for e in events] == [c.author.user.id]
    session_for(c.author.user)
    assert len(notes(db, c.approver.user, NotificationKind.SSO_RECOVERY_USED)) == 1  # a day
    assert notes(db, c.author.user, NotificationKind.SSO_RECOVERY_USED) == []


def test_the_requirement_needs_two_people_to_start_and_one_to_end(
    make_company: Any, make_user: Any, session_for: Any
) -> None:
    c = make_company()
    user = make_user(c.org, Role.AUDITOR)
    s = session_for(user)
    r = c.author.post(f"{c.path}/draft", json=settings_body(c.idp, sso_required=True))
    assert r.json()["required"] is False
    assert s.get(f"/organizations/{c.org.id}").status_code == 200
    assert c.test().endswith("test=ok")
    assert c.approve(c.author).status_code == 403
    assert c.approve().json()["required"] is True
    assert s.get(f"/organizations/{c.org.id}").status_code == 404
    r = c.author.post(f"{c.path}/requirement/lift")
    assert r.json()["required"] is False and r.json()["active"] is not None
    assert s.get(f"/organizations/{c.org.id}").status_code == 200
    r = c.author.post(f"{c.path}/requirement/lift")
    assert r.json()["error"]["code"] == "sso.not_required"


# ---------------------------------------------------------------------------
# My sessions and linked identities
# ---------------------------------------------------------------------------


def test_my_sessions(make_user: Any, session_for: Any, make_org: Any) -> None:
    org = make_org(OrganizationKind.PROVIDER)
    user, other = make_user(org, Role.AUDITOR), make_user(org, Role.AUDITOR)
    a, b, c = (session_for(user) for _ in range(3))
    stranger = session_for(other)
    rows = a.get("/users/me/sessions").json()
    assert len(rows) == 3 and [r["auth_method"] for r in rows] == ["password"] * 3
    current = next(r for r in rows if r["current"])
    url = "/users/me/sessions"
    r = a.client.delete(f"{API}{url}/{current['id']}", headers=a.headers())
    assert (r.status_code, r.json()["error"]["code"]) == (409, "session.current")
    theirs = stranger.get(url).json()[0]["id"]
    assert a.client.delete(f"{API}{url}/{theirs}", headers=a.headers()).status_code == 404
    b_id = next(r["id"] for r in b.get(url).json() if r["current"])
    assert a.client.delete(f"{API}{url}/{b_id}").status_code == 403  # no CSRF token
    assert a.client.delete(f"{API}{url}/{b_id}", headers=a.headers()).status_code == 204
    assert b.get("/users/me").status_code == 401
    assert a.post(f"{url}/close-others").json() == {"revoked": 1}
    assert c.get("/users/me").status_code == 401
    assert stranger.get("/users/me").status_code == 200
    assert len(a.get(url).json()) == 1


def test_links_are_removed_by_the_person_or_an_administrator(
    make_company: Any, db: Session, app: Any, make_user: Any, session_for: Any
) -> None:
    c, elsewhere = make_company(), make_company(active=False)
    user, colleague = make_user(c.org, Role.AUDITOR), make_user(c.org, Role.AUDITOR)
    link(db, app, c.idp, user)
    link(db, app, c.idp, colleague)
    s, theirs = sso_session(db, app, c.idp, user), sso_session(db, app, c.idp, colleague)
    mine = s.get("/users/me/identities").json()
    assert [i["company_email"] for i in mine] == [user.email]
    url = f"{API}/users/me/identities/{mine[0]['id']}"
    assert theirs.client.delete(url, headers=theirs.headers()).status_code == 404
    by_password = session_for(user)
    assert by_password.client.delete(url, headers=by_password.headers()).status_code == 204
    assert s.get("/users/me").status_code == 401  # the SSO session ends with the link
    assert by_password.get("/users/me").status_code == 200
    # The next sign-in asks for the confirmation again.
    assert sso(app, c.idp, user.email)[1] == "/en/login?sso=confirm"

    members = {m["user"]["id"]: m for m in c.refresh()["members"]}
    identity = members[str(colleague.id)]["identity_id"]
    assert members[str(user.id)]["identity_id"] is None
    path = f"{API}{elsewhere.path}/identities/{identity}"
    r = elsewhere.author.client.delete(path, headers=elsewhere.author.headers())
    assert r.status_code == 404
    path = f"{API}{c.path}/identities/{identity}"
    assert c.author.client.delete(path, headers=c.author.headers()).status_code == 200
    assert theirs.get("/users/me").status_code == 401


# ---------------------------------------------------------------------------
# Reminders, signals, dashboards, database rules, settings
# ---------------------------------------------------------------------------


def test_reminders_once_per_date(make_company: Any, db: Session) -> None:
    c = make_company(secret_expires_on=str(today() + timedelta(days=60)))
    kind = NotificationKind.SSO_EXPIRING

    def count() -> int:
        return len(notes(db, c.author.user, kind))

    assert maintenance.remind(db) == 0  # proof in 90 days, secret in 60
    in_30 = today() + timedelta(days=30)
    assert maintenance.remind(db, in_30) == 2 and count() == 1  # both administrators
    assert maintenance.remind(db, in_30 + timedelta(days=1)) == 0
    assert maintenance.remind(db, today() + timedelta(days=53)) == 2
    assert maintenance.remind(db, today() + timedelta(days=61)) == 4  # secret over, proof near
    prove(db, c.org, days=400)
    assert maintenance.remind(db, today() + timedelta(days=62)) == 0


def test_old_attempts_are_purged(make_company: Any, db: Session, app: Any) -> None:
    make_company()
    begin(TestClient(app, base_url="http://testserver"), f"x@{DOMAIN}")
    assert maintenance.purge_attempts(db) == 0
    db.execute(update(SsoAttempt).values(expires_at=utcnow() - timedelta(days=2)))
    assert maintenance.purge_attempts(db) == 2  # the test and the sign-in


def test_repeated_failures_are_told_once_a_day(make_company: Any, db: Session, app: Any) -> None:
    c = make_company()
    for _ in range(FAILURE_ALERT_THRESHOLD + 2):
        assert sso(app, c.idp, f"nobody@{DOMAIN}")[1] == FAILED
    assert len(notes(db, c.author.user, NotificationKind.SSO_FAILURES)) == 1


def test_dashboard_counters(
    make_company: Any, db: Session, app: Any, make_user: Any, make_org: Any, session_for: Any
) -> None:
    def seen(s: LoggedIn) -> dict[str, int]:
        return {x["key"]: x["value"] for x in s.get("/dashboards/client").json()["counters"]}

    c = make_company(OrganizationKind.CLIENT)
    user = make_user(c.org, Role.CLIENT_USER)
    counters = seen(c.author)
    assert (counters["sso_to_approve"], counters["sso_unlinked"]) == (0, 3)
    link(db, app, c.idp, user)
    c.author.post(f"{c.path}/draft", json=settings_body(c.idp))
    assert c.test().endswith("test=ok")
    assert seen(c.author)["sso_to_approve"] == 0
    counters = seen(c.approver)
    assert (counters["sso_to_approve"], counters["sso_unlinked"]) == (1, 2)
    plain = session_for(make_user(make_org(OrganizationKind.CLIENT), Role.CLIENT_ADMIN))
    assert "sso_unlinked" not in seen(plain)


def test_the_database_refuses_what_the_application_never_does(
    make_company: Any, db: Session, app: Any, make_user: Any
) -> None:
    c = make_company()
    link(db, app, c.idp, make_user(c.org, Role.AUDITOR))
    row = db.scalar(select(SsoConnection).where(SsoConnection.organization_id == c.org.id))
    assert row is not None
    frozen = (
        "UPDATE sso_connections SET issuer = 'https://evil.example'",
        "UPDATE sso_connections SET client_secret_encrypted = 'x'",
        "UPDATE sso_connections SET domains = '[\"evil.example\"]'",
        "UPDATE sso_connections SET status = 'DRAFT'",
        f"UPDATE sso_connections SET approved_by_user_id = '{c.author.user.id}'",  # noqa: S608
        "DELETE FROM sso_connections",
        "TRUNCATE sso_connections CASCADE",
        "UPDATE sso_identities SET subject = 'x'",
        f"UPDATE sso_identities SET user_id = '{c.author.user.id}'",  # noqa: S608
        "DELETE FROM sso_identities",
        "UPDATE sso_events SET action = 'x'",
        "DELETE FROM sso_events",
        "INSERT INTO sso_active_domains (domain, connection_id, organization_id) "  # noqa: S608
        f"VALUES ('evil.example', '{row.id}', '{c.org.id}')",
    )
    for sql in frozen:
        with owner_role(db), pytest.raises(DBAPIError), db.begin_nested():
            db.execute(text(sql))
    # Four eyes and "tested first" hold even if the service forgot them.
    c.author.post(f"{c.path}/draft", json=settings_body(c.idp))
    draft = "WHERE status = 'DRAFT' AND organization_id = :org"
    for who, tested in ((c.author.user.id, "now()"), (c.approver.user.id, "NULL")):
        with pytest.raises((IntegrityError, DBAPIError)), db.begin_nested():
            db.execute(
                text(f"UPDATE sso_connections SET tested_at = {tested} {draft}"),  # noqa: S608
                {"org": c.org.id},
            )
            db.execute(
                text(
                    "UPDATE sso_connections SET status = 'ACTIVE', approved_at = now(), "  # noqa: S608
                    f"approved_by_user_id = :who {draft}"
                ),
                {"who": who, "org": c.org.id},
            )
    with pytest.raises(IntegrityError), db.begin_nested():
        db.execute(text("UPDATE user_sessions SET auth_method = 'sso'"))


def test_test_issuers_are_refused_outside_development() -> None:
    for environment in ("staging", "production"):
        with pytest.raises(ValueError, match="CA_SSO_TEST_ISSUERS"):
            Settings(environment=environment, sso_test_issuers=["http://localhost:9400"])
