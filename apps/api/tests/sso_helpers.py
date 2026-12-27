"""Set-up shared by the single sign-on tests (Sprint 13)."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.audit_domain import DomainVerificationStatus
from app.core.config import get_settings
from app.core.rbac import OrganizationKind, Role
from app.db.base import utcnow
from app.models import DomainVerification, Membership, Organization, User
from app.services.sso import oidc
from tests.conftest import API, PASSWORD, LoggedIn, _auto_mfa
from tests.fake_idp import CLIENT_ID, CLIENT_SECRET, FakeIdp

DOMAIN = "example.com"  # the domain of the addresses made by ``make_user``


@pytest.fixture
def idp(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeIdp]:
    provider = FakeIdp().start()
    monkeypatch.setattr(get_settings(), "sso_test_issuers", [provider.issuer])
    oidc.clear_cache()
    yield provider
    provider.stop()
    oidc.clear_cache()


def prove(db: Session, org: Organization, domain: str = DOMAIN, days: int = 90) -> None:
    now = utcnow()
    db.add(
        DomainVerification(
            organization_id=org.id,
            domain=domain,
            token=f"cyberaudit-verification={uuid.uuid4().hex}",
            status=DomainVerificationStatus.VERIFIED,
            expires_at=now,
            verified_at=now,
            valid_until=now + timedelta(days=days),
        )
    )
    db.flush()


def settings_body(idp: FakeIdp, **extra: Any) -> dict[str, Any]:
    return {
        "display_name": "Company directory",
        "issuer": idp.issuer,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "domains": [DOMAIN],
        **extra,
    }


def follow(client: TestClient, path: str) -> str:
    """The callback, without following the redirect: where the browser is sent."""
    r = client.get(path, follow_redirects=False)
    assert r.status_code == 303, r.text
    return str(r.headers["location"])


@dataclass
class Company:
    """An organisation with two administrators and a connection in use."""

    db: Session
    app: Any
    idp: FakeIdp
    org: Organization
    author: LoggedIn
    approver: LoggedIn
    path: str
    overview: dict[str, Any]

    def refresh(self, by: LoggedIn | None = None) -> dict[str, Any]:
        r = (by or self.author).get(self.path)
        assert r.status_code == 200, r.text
        self.overview = r.json()
        return self.overview

    def test(self, by: LoggedIn | None = None, **who: Any) -> str:
        """Runs a test sign-in; the page the browser ends on."""
        s = by or self.author
        version = self.refresh(s)["draft"]["version"]
        r = s.post(f"{self.path}/draft/test", json={"version": version})
        assert r.status_code == 200, r.text
        who = {"email": s.user.email, **who}
        return follow(s.client, self.idp.authorize(r.json()["authorization_url"], **who))

    def approve(self, by: LoggedIn | None = None) -> Any:
        s = by or self.approver
        version = self.refresh(s)["draft"]["version"]
        return s.post(f"{self.path}/draft/approve", json={"version": version})

    def activate(self, **extra: Any) -> Company:
        r = self.author.post(f"{self.path}/draft", json=settings_body(self.idp, **extra))
        assert r.status_code == 201, r.text
        assert self.test().endswith("test=ok")
        r = self.approve()
        assert r.status_code == 200, r.text
        self.overview = r.json()
        return self


def company(
    db: Session,
    app: Any,
    idp: FakeIdp,
    make_org: Any,
    make_user: Any,
    session_for: Any,
    kind: OrganizationKind = OrganizationKind.PROVIDER,
    *,
    active: bool = True,
    **extra: Any,
) -> Company:
    org = make_org(kind)
    role = Role.ORG_ADMIN if kind == OrganizationKind.PROVIDER else Role.CLIENT_ADMIN
    author, approver = (session_for(make_user(org, role)) for _ in range(2))
    prove(db, org)
    c = Company(db, app, idp, org, author, approver, f"/organizations/{org.id}/sso", {})
    return c.activate(**extra) if active else c


def begin(client: TestClient, email: str) -> str:
    r = client.post(f"{API}/auth/sso/start", json={"email": email, "locale": "en"})
    assert r.status_code == 200, r.text
    return str(r.json()["authorization_url"])


def sso(app: Any, idp: FakeIdp, email: str, **claims: Any) -> tuple[TestClient, str]:
    """A new browser signs in at the provider: the client and where it was sent."""
    client = TestClient(app, base_url="http://testserver")
    return client, follow(client, idp.authorize(begin(client, email), email, **claims))


def link(db: Session, app: Any, idp: FakeIdp, user: User, **claims: Any) -> TestClient:
    """First sign-in of an existing account: confirmed with password and authenticator."""
    client, where = sso(app, idp, user.email, **claims)
    assert where == "/en/login?sso=confirm", where
    r = client.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    s = LoggedIn(client, user, r.json())
    _auto_mfa(db, s, user, None)
    r = s.post("/auth/sso/link")
    assert r.status_code == 204, r.text
    return client


def sso_session(db: Session, app: Any, idp: FakeIdp, user: User, **claims: Any) -> LoggedIn:
    """A linked person signs in with the company account and the authenticator."""
    client, where = sso(app, idp, user.email, **claims)
    assert where == "/en/mfa", where
    s = LoggedIn(client, user, {"status": "mfa_required"})
    _auto_mfa(db, s, user, None)
    return s


def member(db: Session, org: Organization, user: User, role: Role) -> None:
    db.add(Membership(user_id=user.id, organization_id=org.id, role=role))
    db.flush()
    db.refresh(user)
