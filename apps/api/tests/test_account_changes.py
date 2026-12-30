"""Sprint 21 — what follows when something about a person's own account changes: the
password (R123, R124) and the name (R125)."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import TokenPurpose
from app.core.rbac import OrganizationKind, Role
from app.models import AuditEvent, User, UserToken
from app.services import account_tokens
from app.services.audit import record_event
from tests.conftest import PASSWORD
from tests.test_audits import Engagement, create_audit, eng, privileged  # noqa: F401
from tests.test_operations import new_request, upload
from tests.test_security_log import log

API = "/api/v1"
NEW = "Another-Horse-43!"


@pytest.fixture
def mails(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str, str]]:
    sent: list[tuple[str, str, str]] = []

    def capture(to: str, subject: str, body: str, template: str = "generic", **_: Any) -> bool:
        sent.append((to, template, body))
        return True

    monkeypatch.setattr("app.services.notifications._enqueue_email", capture)
    monkeypatch.setattr("app.services.account_tokens._enqueue_email", capture)
    return sent


def _links(db: Session, user: User) -> dict[str, str]:
    """Every kind of link that sets a password."""
    out = {
        "password/reset": account_tokens.issue(db, user, TokenPurpose.PASSWORD_RESET),
        "invitations/accept": account_tokens.issue(db, user, TokenPurpose.INVITATION),
    }
    db.commit()
    return out


# ------------------------------------------------------------------ the password


def test_links_sent_before_stop_working_when_the_password_changes(
    eng: Engagement,  # noqa: F811
    db: Session,
    client: TestClient,
    mails: list[tuple[str, str, str]],
) -> None:
    me = eng.auditor
    links = _links(db, me.user)
    others = _links(db, eng.lead.user)
    r = me.post("/auth/password/change", json={"current_password": PASSWORD, "new_password": NEW})
    assert r.status_code == 204, r.text
    assert [(to, name) for to, name, _ in mails] == [(me.user.email, "password_changed")]
    for path, token in links.items():
        r = client.post(f"{API}/auth/{path}", json={"token": token, "new_password": PASSWORD})
        assert (r.status_code, r.json()["error"]["code"]) == (400, "auth.token_invalid"), path
    assert len(mails) == 1
    # Nobody else's.
    r = client.post(
        f"{API}/auth/password/reset",
        json={"token": others["password/reset"], "new_password": NEW},
    )
    assert r.status_code == 204


def test_a_wrong_password_changes_and_tells_nothing(
    eng: Engagement,  # noqa: F811
    db: Session,
    client: TestClient,
    mails: list[tuple[str, str, str]],
) -> None:
    token = _links(db, eng.auditor.user)["password/reset"]
    r = eng.auditor.post(
        "/auth/password/change", json={"current_password": "Wrong-Horse-1!", "new_password": NEW}
    )
    assert r.status_code == 400
    assert mails == []
    r = client.post(f"{API}/auth/password/reset", json={"token": token, "new_password": NEW})
    assert r.status_code == 204


@pytest.mark.parametrize("path", ["password/reset", "invitations/accept"])
def test_one_link_used_ends_the_others_and_the_person_is_told(
    path: str,
    eng: Engagement,  # noqa: F811
    db: Session,
    client: TestClient,
    mails: list[tuple[str, str, str]],
) -> None:
    user = eng.client_user.user  # has signed in before
    links = _links(db, user)
    r = client.post(f"{API}/auth/{path}", json={"token": links.pop(path), "new_password": NEW})
    assert r.status_code == 204, r.text
    assert [(to, name) for to, name, _ in mails] == [(user.email, "password_reset_done")]
    assert NEW not in mails[0][2]
    for other, token in links.items():
        r = client.post(f"{API}/auth/{other}", json={"token": token, "new_password": PASSWORD})
        assert r.status_code == 400, other


def test_a_first_password_needs_no_warning(
    make_org: Any,
    privileged: Any,
    db: Session,
    client: TestClient,
    mails: list[Any],  # noqa: F811
) -> None:
    org = make_org(OrganizationKind.CLIENT)
    admin = privileged(org, Role.CLIENT_ADMIN)
    r = admin.post(
        f"/organizations/{org.id}/invitations",
        json={"email": "new@example.com", "full_name": "New Person", "role": "client_user"},
    )
    assert r.status_code == 201, r.text
    token = mails.pop()[2].split("#token=")[1].split()[0]
    r = client.post(f"{API}/auth/invitations/accept", json={"token": token, "new_password": NEW})
    assert r.status_code == 204
    assert mails == []
    row = db.scalars(select(UserToken).where(UserToken.used_at.is_(None))).all()
    assert row == []


# ------------------------------------------------------------------ the name


def _downloads(who: Any, org: Any) -> list[tuple[str, str | None, bool]]:
    return [
        (e["actor_name"], e["actor_name_now"], e["actor_name_unsure"])
        for e in log(who, org)
        if e["action"] == "request.download"
    ]


def test_the_log_keeps_the_name_of_the_moment(eng: Engagement, db: Session) -> None:  # noqa: F811
    who = eng.auditor
    who.user.full_name, eng.lead.user.full_name = "Ana Marin", "Dan Lupu"
    db.commit()
    audit = create_audit(eng)["id"]
    r = eng.lead.post(
        f"/audits/{audit}/team", json={"user_id": str(who.user.id), "role": "auditor"}
    )
    assert r.status_code == 201, r.text
    req = new_request(eng, audit)
    file = upload(eng.client_admin, audit, req["id"]).json()["id"]

    def download() -> None:
        path = f"/audits/{audit}/requests/{req['id']}/files/{file}/download"
        assert who.get(path).status_code == 200

    download()
    for name in ("Dan Lupu", "Ana Lupu"):
        r = who.patch("/users/me", json={"full_name": name})
        assert (r.status_code, r.json()["full_name"]) == (200, name)
        download()

    # Newest first; each with what the person was called then.
    expected = [
        ("Ana Lupu", None, False),
        ("Dan Lupu", "Ana Lupu", False),
        ("Ana Marin", "Ana Lupu", False),
    ]
    assert _downloads(eng.client_admin, eng.client) == expected
    assert _downloads(eng.lead, eng.provider) == expected
    history = eng.client_admin.get(f"/audits/{audit}/history", params={"limit": 200}).json()
    assert [
        (h["actor_name"], h["actor_name_now"]) for h in history if h["action"] == "request.download"
    ] == [e[:2] for e in expected]
    added = next(e for e in log(eng.client_admin, eng.client) if e["action"] == "team.add"
                 and e["target_id"] == str(who.user.id))  # fmt: skip
    assert (added["target_name"], added["target_name_now"]) == ("Ana Marin", "Ana Lupu")

    # The person's own organisation sees the change; the client only the names it knows.
    changes = [e for e in log(eng.lead, eng.provider) if e["action"] == "user.name_change"]
    assert [(e["actor_name"], e["details"]) for e in changes] == [
        ("Dan Lupu", {"from": "Dan Lupu", "to": "Ana Lupu"}),
        ("Ana Marin", {"from": "Ana Marin", "to": "Dan Lupu"}),
    ]
    assert "user.name_change" not in {e["action"] for e in log(eng.client_admin, eng.client)}


def test_a_name_that_changed_before_the_log_kept_it_is_marked(
    eng: Engagement,
    db: Session,  # noqa: F811
) -> None:
    user = eng.client_user.user
    signed_in = record_event(db, action="auth.login", outcome="success", actor_user_id=user.id)
    record_event(  # as it was recorded until Sprint 21
        db,
        action="user.profile_update",
        outcome="success",
        actor_user_id=user.id,
        details={"fields": ["full_name"]},
    )
    after = record_event(db, action="auth.login", outcome="success", actor_user_id=user.id)
    db.flush()
    shown = {e["id"]: e for e in log(eng.client_admin, eng.client)}
    assert shown[signed_in.id]["actor_name_unsure"] is True
    assert shown[signed_in.id]["actor_name"] == user.full_name
    assert shown[after.id]["actor_name_unsure"] is False


def test_only_what_really_changed_is_recorded(eng: Engagement, db: Session) -> None:  # noqa: F811
    me = eng.auditor

    def recorded() -> list[tuple[str, dict[str, Any]]]:
        return [
            (a, d)
            for a, d in db.execute(
                select(AuditEvent.action, AuditEvent.details)
                .where(AuditEvent.action.in_(["user.name_change", "user.profile_update"]))
                .order_by(AuditEvent.id)
            )
        ]

    same = {"full_name": me.user.full_name, "locale": me.user.locale}
    assert me.patch("/users/me", json=same).status_code == 200
    assert recorded() == []
    assert me.patch("/users/me", json={**same, "locale": "en"}).status_code == 200
    assert recorded() == [("user.profile_update", {"fields": ["locale"]})]
