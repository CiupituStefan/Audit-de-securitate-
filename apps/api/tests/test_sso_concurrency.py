"""Sprint 13 — single sign-on under real concurrency on PostgreSQL.

Same method as tests/test_operations_concurrency.py: committed data, one HTTP client and
one database connection per thread, all calls released at the same instant.

    CA_RUN_CONCURRENCY=1 pytest tests/test_sso_concurrency.py
"""

from __future__ import annotations

import os
import uuid
from collections import Counter
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rbac import Role
from app.core.sso import ConnectionStatus
from app.models import SsoConnection, SsoIdentity, User, UserSession
from tests.conftest import API, PASSWORD, TEST_MFA_SECRETS, LoggedIn, _auto_mfa, totp_now
from tests.sso_helpers import (
    DOMAIN,
    Company,
    begin,
    company,
    follow,
    idp,  # noqa: F401
    link,
    settings_body,
    sso,
)
from tests.test_report_concurrency import app, connection, db, race, twin  # noqa: F401

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)

N = 8
OK = "/en/mfa"
FAILED = "/en/login?sso=failed"


@pytest.fixture(autouse=True)
def clean(db: Session, monkeypatch: pytest.MonkeyPatch) -> Any:  # noqa: F811
    """The data is committed and every organisation here uses the same domain: the one of
    an earlier test must not keep it."""
    monkeypatch.setattr(get_settings(), "login_ip_rate_limit_per_minute", 100_000)
    yield
    db.rollback()
    db.execute(text("DELETE FROM sso_active_domains"))
    db.commit()


@pytest.fixture
def make_company(db, app, idp, make_org, make_user, session_for):  # type: ignore[no-untyped-def] # noqa: F811
    def _make(**kw: Any) -> Company:
        c = company(db, app, idp, make_org, make_user, session_for, **kw)
        db.commit()
        return c

    return _make


def raised(results: list[Any]) -> list[Any]:
    for r in results:
        assert not isinstance(r, Exception), repr(r)
    return results


def open_sso_sessions(db: Session, c: Company) -> int:  # noqa: F811
    db.rollback()
    return int(
        db.scalar(
            select(func.count())
            .select_from(UserSession)
            .where(
                UserSession.sso_organization_id == c.org.id,
                UserSession.revoked_at.is_(None),
            )
        )
        or 0
    )


def links(db: Session, c: Company) -> list[SsoIdentity]:  # noqa: F811
    db.rollback()
    db.expire_all()
    return list(
        db.scalars(
            select(SsoIdentity).where(
                SsoIdentity.organization_id == c.org.id, SsoIdentity.removed_at.is_(None)
            )
        )
    )


def copy(client: TestClient) -> TestClient:
    other = TestClient(client.app, base_url="http://testserver")
    for cookie in client.cookies.jar:
        other.cookies.jar.set_cookie(cookie)
    return other


def test_one_callback_opens_one_session(
    make_company: Any,
    db: Session,  # noqa: F811
    app: Any,  # noqa: F811
    make_user: Any,
) -> None:
    c = make_company()
    user = make_user(c.org, Role.AUDITOR)
    db.commit()
    link(db, app, c.idp, user)
    client = TestClient(app, base_url="http://testserver")
    back = c.idp.authorize(begin(client, user.email), user.email)
    clients = [copy(client) for _ in range(N)]
    before = open_sso_sessions(db, c)
    out = raised(race([lambda x=x: follow(x, back) for x in clients]))
    assert Counter(out) == {OK: 1, FAILED: N - 1}
    assert open_sso_sessions(db, c) == before + 1


def test_an_invitation_is_completed_once(
    make_company: Any,
    db: Session,  # noqa: F811
    app: Any,  # noqa: F811
) -> None:
    c = make_company()
    email = f"new-{uuid.uuid4().hex[:8]}@{DOMAIN}"
    invitation = {"email": email, "full_name": "New Person", "role": "auditor", "locale": "en"}
    r = c.author.post(f"/organizations/{c.org.id}/invitations", json=invitation)
    assert r.status_code == 201, r.text
    # Different company accounts claiming the same invited address, at the same moment.
    ready = []
    for i in range(N):
        client = TestClient(app, base_url="http://testserver")
        ready.append((client, c.idp.authorize(begin(client, email), email, sub=f"{email}-{i}")))
    out = raised(race([lambda x=x, b=b: follow(x, b) for x, b in ready]))
    assert Counter(out) == {OK: 1, "/en/login?sso=confirm": N - 1}
    assert len(links(db, c)) == 1


def test_one_link_for_one_confirmation(
    make_company: Any,
    db: Session,  # noqa: F811
    app: Any,  # noqa: F811
    make_user: Any,
) -> None:
    c = make_company()
    user = make_user(c.org, Role.AUDITOR)
    db.commit()
    client, where = sso(app, c.idp, user.email)
    assert where.endswith("sso=confirm")
    r = client.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
    s = LoggedIn(client, user, r.json())
    _auto_mfa(db, s, user, None)
    twins = [LoggedIn(copy(client), user, s.body) for _ in range(N)]
    out = raised(race([lambda t=t: t.post("/auth/sso/link").status_code for t in twins]))
    assert Counter(out) == {204: 1, 409: N - 1}
    assert len(links(db, c)) == 1


def test_one_company_account_for_one_person(
    make_company: Any,
    db: Session,  # noqa: F811
    app: Any,  # noqa: F811
    make_user: Any,
) -> None:
    """The same ``sub`` presented with the addresses of several members: one link."""
    c = make_company()
    people = []
    for _ in range(4):
        user = make_user(c.org, Role.AUDITOR)
        db.commit()
        client, where = sso(app, c.idp, user.email, sub="shared-account")
        assert where.endswith("sso=confirm")
        r = client.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
        s = LoggedIn(client, user, r.json())
        _auto_mfa(db, s, user, None)
        people.append(s)
    out = raised(race([lambda s=s: s.post("/auth/sso/link").status_code for s in people]))
    assert Counter(out)[204] == 1 and set(out) <= {204, 403, 409}, out
    assert len(links(db, c)) == 1


def test_disabling_leaves_no_session_behind(
    make_company: Any,
    db: Session,  # noqa: F811
    app: Any,  # noqa: F811
    make_user: Any,
) -> None:
    """Callbacks and authenticator codes racing with the switch-off: whatever wins, no
    session of the disabled connection stays open."""
    c = make_company()
    users: list[User] = []
    for _ in range(6):
        user = make_user(c.org, Role.AUDITOR)
        db.commit()
        link(db, app, c.idp, user)
        users.append(user)
    calls: list[Any] = []
    for user in users[:3]:
        client = TestClient(app, base_url="http://testserver")
        back = c.idp.authorize(begin(client, user.email), user.email)
        calls.append(lambda x=client, b=back: follow(x, b))
    for user in users[3:]:
        client, where = sso(app, c.idp, user.email)
        assert where == OK
        # The code used for the link must not be the one used now.
        db.execute(text("UPDATE users SET mfa_last_used_step = NULL WHERE id = :u"), {"u": user.id})
        db.commit()
        s = LoggedIn(client, user, {})
        code = totp_now(TEST_MFA_SECRETS[user.id])
        calls.append(lambda s=s, k=code: s.post("/auth/mfa/verify", json={"code": k}).status_code)
    off = twin(c.author)
    calls.insert(3, lambda: off.post(f"{c.path}/disable").status_code)
    out = raised(race(calls))
    assert out[3] == 200, out
    assert set(out[:3]) <= {OK, FAILED} and set(out[4:]) <= {200, 401}, out
    assert open_sso_sessions(db, c) == 0


def test_one_approval_and_one_owner_of_a_domain(
    make_company: Any,
    db: Session,  # noqa: F811
) -> None:
    """Three organisations that all proved the domain, approved at the same moment by
    two people each clicking twice: one connection gets it."""
    companies = [make_company(active=False) for _ in range(3)]
    calls = []
    for c in companies:
        r = c.author.post(f"{c.path}/draft", json=settings_body(c.idp))
        assert r.status_code == 201, r.text
        assert c.test().endswith("test=ok")
        version = c.refresh()["draft"]["version"]
        for _ in range(2):
            s = twin(c.approver)
            calls.append(
                lambda s=s, c=c, v=version: (
                    s.post(f"{c.path}/draft/approve", json={"version": v}).status_code
                )
            )
    out = raised(race(calls))
    assert Counter(out) == {200: 1, 409: 5}, out
    db.rollback()
    ids = [c.org.id for c in companies]
    active = db.scalars(
        select(SsoConnection).where(
            SsoConnection.organization_id.in_(ids),
            SsoConnection.status == ConnectionStatus.ACTIVE,
        )
    ).all()
    assert len(active) == 1


def test_a_draft_is_not_approved_after_an_edit(
    make_company: Any,
    db: Session,  # noqa: F811
) -> None:
    """Edit and approval of the same version: exactly one of them happens."""
    for _ in range(4):
        c = make_company(active=False)
        c.author.post(f"{c.path}/draft", json=settings_body(c.idp))
        assert c.test().endswith("test=ok")
        version = c.refresh()["draft"]["version"]
        body = settings_body(c.idp, version=version, display_name="Edited")
        out = raised(
            race(
                [
                    lambda c=c, b=body: c.author.put(f"{c.path}/draft", json=b).status_code,
                    lambda c=c, v=version: (
                        c.approver.post(f"{c.path}/draft/approve", json={"version": v}).status_code
                    ),
                ]
            )
        )
        assert sorted(out)[0] == 200 and sorted(out)[1] in (404, 409), out
        view = c.refresh()
        if out[0] == 200:
            assert view["active"] is None and view["draft"]["display_name"] == "Edited"
        else:
            assert view["draft"] is None and view["active"]["display_name"] != "Edited"
        db.execute(text("DELETE FROM sso_active_domains"))
        db.commit()


def test_two_drafts_at_once(make_company: Any, db: Session) -> None:  # noqa: F811
    c = make_company(active=False)
    body = settings_body(c.idp)
    calls = [
        lambda s=twin(s): s.post(f"{c.path}/draft", json=body).status_code
        for s in (c.author, c.approver) * 3
    ]
    assert Counter(raised(race(calls))) == {201: 1, 409: 5}
