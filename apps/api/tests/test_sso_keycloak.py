"""Sprint 13 — sign-in through a real OpenID Connect provider (Keycloak).

Needs a throwaway Keycloak server; CI starts one, pinned by digest (job ``keycloak``):

    CA_TEST_KEYCLOAK_URL=http://127.0.0.1:8085 CA_TEST_KEYCLOAK_ADMIN_PASSWORD=... \\
        pytest tests/test_sso_keycloak.py --no-cov
"""

from __future__ import annotations

import html
import os
import re
import uuid
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rbac import Role
from app.models import AuditEvent
from app.services.sso import oidc
from tests.conftest import API, PASSWORD, LoggedIn, _auto_mfa
from tests.sso_helpers import DOMAIN, begin, follow, prove

URL = os.environ.get("CA_TEST_KEYCLOAK_URL", "").rstrip("/")
ADMIN_PASSWORD = os.environ.get("CA_TEST_KEYCLOAK_ADMIN_PASSWORD", "")
KEYCLOAK_PASSWORD = "company-password-1"  # noqa: S105 (throwaway realm)

pytestmark = pytest.mark.skipif(not URL, reason="CA_TEST_KEYCLOAK_URL is not set")


class Keycloak:
    """One realm for one test, made and removed through the administration API."""

    def __init__(self) -> None:
        self.http = httpx.Client(timeout=30, trust_env=False)
        self.realm = f"t-{uuid.uuid4().hex[:10]}"
        self.issuer = f"{URL}/realms/{self.realm}"
        self.client_id = "cyberaudit"
        self.secret = uuid.uuid4().hex
        r = self.http.post(
            f"{URL}/realms/master/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": "admin",
                "password": ADMIN_PASSWORD,
            },
        )
        assert r.status_code == 200, r.text
        self.http.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
        self.admin("POST", "", {"realm": self.realm, "enabled": True}, root=True)
        self.admin(
            "POST",
            "/clients",
            {
                "clientId": self.client_id,
                "secret": self.secret,
                "protocol": "openid-connect",
                "publicClient": False,
                "standardFlowEnabled": True,
                "directAccessGrantsEnabled": False,
                "redirectUris": [oidc.redirect_uri()],
                "attributes": {"pkce.code.challenge.method": "S256"},
            },
        )

    def admin(self, method: str, path: str, body: Any = None, *, root: bool = False) -> Any:
        base = f"{URL}/admin/realms" + ("" if root else f"/{self.realm}")
        r = self.http.request(method, base + path, json=body)
        assert r.is_success, (method, path, r.status_code, r.text)
        return r.json() if r.content else None

    def user(self, email: str, **extra: Any) -> str:
        self.admin(
            "POST",
            "/users",
            {
                "username": email.split("@")[0],
                "email": email,
                "emailVerified": True,
                "firstName": "Company",
                "lastName": "Person",
                "enabled": True,
                "credentials": [
                    {"type": "password", "value": KEYCLOAK_PASSWORD, "temporary": False}
                ],
                **extra,
            },
        )
        found = self.admin("GET", f"/users?email={email}&exact=true")
        return str(found[0]["id"])

    def sign_in(self, url: str, email: str, password: str = KEYCLOAK_PASSWORD) -> str:
        """The person's browser at Keycloak: its page, its form, its redirect. Returns the
        address of our callback."""
        with httpx.Client(timeout=30, trust_env=False) as browser:
            page = browser.get(url)
            assert page.status_code == 200, page.text[-2000:]
            form = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page.text)
            assert form, page.text[-2000:]
            # Its cookies are ``Secure``: a browser sends them to http://localhost all the
            # same, httpx does not.
            sent = "; ".join(f"{c.name}={c.value}" for c in browser.cookies.jar)
            r = browser.post(
                html.unescape(form.group(1)),
                headers={"Cookie": sent},
                data={"username": email.split("@")[0], "password": password},
            )
        assert r.status_code == 302, r.text[-2000:]
        parts = urlsplit(r.headers["location"])
        assert r.headers["location"].startswith(oidc.redirect_uri() + "?")
        return f"{parts.path}?{parts.query}"


@pytest.fixture
def keycloak(monkeypatch: pytest.MonkeyPatch) -> Iterator[Keycloak]:
    monkeypatch.setattr(get_settings(), "sso_test_issuers", [URL])
    oidc.clear_cache()
    k = Keycloak()
    yield k
    k.admin("DELETE", "")
    k.http.close()
    oidc.clear_cache()


@pytest.fixture
def org(db, app, keycloak, make_org, make_user, session_for):  # type: ignore[no-untyped-def]
    """An organisation whose connection was set up, tested and approved with Keycloak."""
    org = make_org()
    author, approver = (session_for(make_user(org, Role.ORG_ADMIN)) for _ in range(2))
    prove(db, org)
    path = f"/organizations/{org.id}/sso"
    r = author.post(
        f"{path}/draft",
        json={
            "display_name": "Keycloak",
            "issuer": keycloak.issuer,
            "client_id": keycloak.client_id,
            "client_secret": keycloak.secret,
            "domains": [DOMAIN],
        },
    )
    assert r.status_code == 201, r.text
    keycloak.user(author.user.email)
    r = author.post(f"{path}/draft/test", json={"version": 1})
    assert r.status_code == 200, r.text
    back = keycloak.sign_in(r.json()["authorization_url"], author.user.email)
    assert follow(author.client, back).endswith("&test=ok")
    version = approver.get(path).json()["draft"]["version"]
    r = approver.post(f"{path}/draft/approve", json={"version": version})
    assert r.status_code == 200, r.text
    return org


def attempt(app: Any, k: Keycloak, hint: str, as_: str | None = None) -> tuple[TestClient, str]:
    client = TestClient(app, base_url="http://testserver")
    return client, follow(client, k.sign_in(begin(client, hint), as_ or hint))


def last_reason(db: Session) -> tuple[str, str | None]:
    e = db.scalar(
        select(AuditEvent)
        .where(AuditEvent.action == "auth.sso_login", AuditEvent.outcome == "failure")
        .order_by(AuditEvent.id.desc())
        .limit(1)
    )
    assert e is not None
    return e.details["reason"], e.details["detail"]


def test_sign_in_with_keycloak(
    org: Any, keycloak: Keycloak, db: Session, app: Any, make_user: Any
) -> None:
    user = make_user(org, Role.AUDITOR)
    subject = keycloak.user(user.email)
    # The first time: the existing account confirms with password and authenticator.
    client, where = attempt(app, keycloak, user.email)
    assert where == "/en/login?sso=confirm"
    r = client.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
    s = LoggedIn(client, user, r.json())
    _auto_mfa(db, s, user, None)
    assert s.post("/auth/sso/link").status_code == 204
    # After that: company account, then the platform's authenticator.
    client, where = attempt(app, keycloak, user.email)
    assert where == "/en/mfa"
    assert client.get(f"{API}/users/me").status_code == 403
    s = LoggedIn(client, user, {"status": "mfa_required"})
    _auto_mfa(db, s, user, None)
    me = s.get("/users/me")
    assert me.status_code == 200
    assert [m["organization_id"] for m in me.json()["memberships"]] == [str(org.id)]
    # A new address inside the company: the same person.
    renamed = f"renamed-{uuid.uuid4().hex[:6]}@{DOMAIN}"
    person = keycloak.admin("GET", f"/users/{subject}")
    keycloak.admin("PUT", f"/users/{subject}", {**person, "email": renamed})
    client = TestClient(app, base_url="http://testserver")
    assert follow(client, keycloak.sign_in(begin(client, user.email), user.email)) == "/en/mfa"
    # An address outside it: refused.
    keycloak.admin("PUT", f"/users/{subject}", {**person, "email": "me@other.example"})
    client = TestClient(app, base_url="http://testserver")
    back = keycloak.sign_in(begin(client, user.email), user.email)
    assert follow(client, back) == "/en/login?sso=failed"
    assert last_reason(db)[0] == "email_domain"


def test_refusals_with_keycloak(
    org: Any, keycloak: Keycloak, db: Session, app: Any, make_user: Any
) -> None:
    stranger = f"stranger-{uuid.uuid4().hex[:6]}@{DOMAIN}"
    keycloak.user(stranger)
    assert attempt(app, keycloak, stranger)[1] == "/en/login?sso=failed"
    assert last_reason(db) == ("account_refused", "not invited")
    unverified = make_user(org, Role.AUDITOR)
    keycloak.user(unverified.email, emailVerified=False)
    assert attempt(app, keycloak, unverified.email)[1] == "/en/login?sso=failed"
    assert last_reason(db)[0] == "email_unverified"
    # A code is accepted by Keycloak once, and by us once.
    user = make_user(org, Role.AUDITOR)
    keycloak.user(user.email)
    client = TestClient(app, base_url="http://testserver")
    back = keycloak.sign_in(begin(client, user.email), user.email)
    assert follow(client, back).endswith("sso=confirm")
    assert follow(client, back).endswith("sso=failed")
    assert last_reason(db)[0] == "attempt_invalid"


def test_changes_made_in_keycloak(
    org: Any,
    keycloak: Keycloak,
    db: Session,
    app: Any,
    make_user: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user = make_user(org, Role.AUDITOR)
    keycloak.user(user.email)
    assert attempt(app, keycloak, user.email)[1].endswith("sso=confirm")
    # A new signing key, with a higher priority: found at the next sign-in.
    realm_id = keycloak.admin("GET", "")["id"]
    keycloak.admin(
        "POST",
        "/components",
        {
            "name": "new-key",
            "providerId": "rsa-generated",
            "providerType": "org.keycloak.keys.KeyProvider",
            "parentId": realm_id,
            "config": {"priority": ["500"], "algorithm": ["RS256"], "keySize": ["2048"]},
        },
    )
    monkeypatch.setattr(get_settings(), "sso_key_refresh_seconds", 0)
    assert attempt(app, keycloak, user.email)[1].endswith("sso=confirm")
    # A regenerated client secret: refused, and the administrators can see why.
    clients = keycloak.admin("GET", f"/clients?clientId={keycloak.client_id}")
    keycloak.admin("POST", f"/clients/{clients[0]['id']}/client-secret")
    assert attempt(app, keycloak, user.email)[1].endswith("sso=failed")
    assert last_reason(db)[0] == "code_refused"
