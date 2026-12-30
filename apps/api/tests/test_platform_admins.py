"""Sprint 21 — platform administrators from the application: one proposes, another approves,
the person accepts; taking it back; never without one."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import cli
from app.core.audit_domain import NotificationKind, TokenPurpose
from app.core.config import get_settings
from app.core.rbac import OrganizationKind, Role
from app.db.base import utcnow
from app.models import AuditEvent, PlatformAdminGrant, User, UserSession, UserToken
from app.services import platform_admins
from app.services.audit import record_event
from app.services.people import earlier_names, removal
from tests.conftest import PASSWORD, LoggedIn
from tests.test_account_changes import mails  # noqa: F401
from tests.test_audits import Engagement, eng, privileged  # noqa: F401
from tests.test_own_account import Mails, proof, refusal, told
from tests.test_security_log import earlier, log  # noqa: F401

API = "/api/v1"
BASE = "/admin/platform-admins"
WHY = "Replaces a colleague who leaves"
NEWCOMER = {"email": "Second.Admin@example.com", "full_name": "Mara Ilie", "locale": "en"}
Kind = NotificationKind


@pytest.fixture
def roots(privileged: Any) -> tuple[LoggedIn, LoggedIn]:  # noqa: F811
    return (
        privileged(None, None, platform_admin=True),
        privileged(None, None, platform_admin=True),
    )


def propose(db: Session, s: LoggedIn, **more: Any) -> Any:
    return s.post(BASE, json=proof(db, s, **{**NEWCOMER, "reason": WHY, **more}))


def waiting(s: LoggedIn) -> dict[str, Any]:
    (row,) = s.get(BASE).json()["proposals"]
    return dict(row)


def step(db: Session, s: LoggedIn, grant_id: str, what: str = "approve") -> Any:
    return s.post(f"{BASE}/{grant_id}/{what}", json=proof(db, s))


def end(db: Session, s: LoggedIn, user: User, reason: str = WHY) -> Any:
    return s.post(f"{BASE}/users/{user.id}/end", json=proof(db, s, reason=reason))


def is_admin(db: Session, user: User) -> bool:
    db.refresh(user)
    return user.is_platform_admin


def events(db: Session) -> list[str]:
    found = AuditEvent.action.startswith("platform_admin.")
    return list(db.scalars(select(AuditEvent.action).where(found).order_by(AuditEvent.id)))


@pytest.fixture
def person(privileged: Any, db: Session) -> LoggedIn:  # noqa: F811
    s: LoggedIn = privileged(None, None)
    s.user.full_name = "Mara Ilie"
    db.commit()
    return s


def test_one_proposes_another_approves_and_the_person_accepts(
    roots: tuple[LoggedIn, LoggedIn],
    db: Session,
    client: TestClient,
    session_for: Any,
    mails: Mails,  # noqa: F811
) -> None:
    first, second = roots
    r = propose(db, first)
    assert r.status_code == 201, r.text
    row = waiting(first)
    assert (row["state"], row["mine"], row["can_approve"]) == ("proposed", True, False)
    assert (row["email"], row["new_account"]) == ("second.admin@example.com", True)
    assert told(db, second.user, Kind.PLATFORM_ADMIN_PROPOSED)
    assert not told(db, first.user, Kind.PLATFORM_ADMIN_PROPOSED)
    assert db.scalar(select(User).where(User.email == row["email"])) is None
    assert mails == [] or {n for _, n, _ in mails} == {"notification"}

    assert refusal(step(db, first, row["id"])) == (409, "platform_admin.second_person")
    mails.clear()
    r = step(db, second, row["id"])
    assert r.status_code == 204, r.text
    user = db.scalars(select(User).where(User.email == row["email"])).one()
    assert not user.is_platform_admin and user.full_name == "Mara Ilie"
    grant = db.scalars(
        select(PlatformAdminGrant).where(PlatformAdminGrant.user_id == user.id)
    ).one()
    assert (grant.email, grant.full_name) == (None, None)
    letter = next(b for to, n, b in mails if (to, n) == (user.email, "platform_admin_offered"))
    token = letter.split("#token=")[1].split()[0]

    # The person chooses a password, enrols the authenticator, and only then accepts.
    r = client.post(
        f"{API}/auth/invitations/accept", json={"token": token, "new_password": PASSWORD}
    )
    assert r.status_code == 204, r.text
    import pyotp

    me = LoggedIn(client, user, {})
    client.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
    assert me.get("/users/me/security").status_code in (401, 403)
    secret = me.post("/auth/mfa/enroll/start").json()["secret"]
    r = me.post("/auth/mfa/enroll/confirm", json={"code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200, r.text
    assert me.get(BASE).status_code == 403
    assert me.get("/users/me/security").json()["platform_admin_offer"] is not None
    other = LoggedIn(TestClient(client.app, base_url="http://testserver"), user, {})
    other.client.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
    db.execute(update(User).where(User.id == user.id).values(mfa_last_used_step=None))
    r = other.post("/auth/mfa/verify", json={"code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200

    def code() -> str:
        db.execute(update(User).where(User.id == user.id).values(mfa_last_used_step=None))
        return pyotp.TOTP(secret).now()

    accept = "/users/me/platform-admin/accept"
    r = me.post(accept, json={"password": "Wrong-Horse-1!", "code": code()})
    assert r.status_code == 400 and not is_admin(db, user)
    r = me.post(accept, json={"password": PASSWORD, "code": code()})
    assert r.status_code == 204, r.text
    assert is_admin(db, user)
    assert me.get(BASE).status_code == 200  # this session goes on, the others end
    assert other.get("/users/me").status_code == 401
    assert me.post(accept, json={"password": PASSWORD, "code": code()}).status_code == 404

    shown = first.get(BASE).json()
    (mine,) = [a for a in shown["administrators"] if a["email"] == user.email]
    assert (mine["via"], mine["proposed_by"]["id"], mine["approved_by"]["id"]) == (
        "application",
        str(first.user.id),
        str(second.user.id),
    )
    assert shown["proposals"] == []
    for root in roots:
        assert told(db, root.user, Kind.PLATFORM_ADMIN_CHANGED)
    assert events(db) == [
        "platform_admin.propose",
        "platform_admin.approve",
        "platform_admin.accept",
    ]


def test_whoever_proposed_cannot_be_the_one_who_decided_in_the_database_either(
    roots: tuple[LoggedIn, LoggedIn], person: LoggedIn, db: Session
) -> None:
    grant = PlatformAdminGrant(
        user_id=person.user.id,
        via="application",
        proposed_by_user_id=roots[0].user.id,
        decided_by_user_id=roots[0].user.id,
        decided_at=utcnow(),
    )
    with pytest.raises(IntegrityError, match="two_people"), db.begin_nested():
        db.add(grant)
        db.flush()
    alone = PlatformAdminGrant(
        user_id=person.user.id,
        via="application",
        proposed_by_user_id=roots[0].user.id,
        accepted_at=utcnow(),
    )
    with pytest.raises(IntegrityError, match="accepted_after_two"), db.begin_nested():
        db.add(alone)
        db.flush()


def test_who_can_be_proposed(
    monkeypatch: pytest.MonkeyPatch,
    roots: tuple[LoggedIn, LoggedIn],
    person: LoggedIn,
    eng: Engagement,  # noqa: F811
    db: Session,
) -> None:
    monkeypatch.setattr(get_settings(), "mfa_rate_limit_per_minute", 100)
    root = roots[0]
    for address, why in (
        (eng.client_user.user.email, "has_access"),
        (roots[1].user.email, "already"),
        (root.user.email, "already"),
    ):
        assert refusal(propose(db, root, email=address)) == (409, f"platform_admin.{why}")
    assert propose(db, root, reason="short").status_code == 422
    person.user.is_active = False
    db.commit()
    assert refusal(propose(db, root, email=person.user.email))[1] == "platform_admin.account_closed"
    person.user.is_active = True
    db.commit()
    assert propose(db, root, email=person.user.email).status_code == 201
    again = propose(db, roots[1], email=person.user.email)
    assert refusal(again) == (409, "platform_admin.already_proposed")
    assert propose(db, root).status_code == 201
    assert refusal(propose(db, root))[1] == "platform_admin.already_proposed"
    # Only administrators.
    for s in (eng.client_admin, eng.lead, person):
        assert s.get(BASE).status_code == 403
        assert propose(db, s, email="x@example.com").status_code == 403


def test_a_single_administrator_cannot_do_it_alone(
    privileged: Any,  # noqa: F811
    db: Session,
) -> None:
    root = privileged(None, None, platform_admin=True)
    assert root.get(BASE).json()["can_propose"] is False
    assert refusal(propose(db, root)) == (409, "platform_admin.only_one")


def test_what_the_person_became_meanwhile_counts(
    roots: tuple[LoggedIn, LoggedIn],
    person: LoggedIn,
    eng: Engagement,  # noqa: F811
    db: Session,
    mails: Mails,  # noqa: F811
) -> None:
    first, second = roots
    propose(db, first, email=person.user.email)
    row = waiting(first)
    invite = {"email": person.user.email, "full_name": "Mara Ilie", "role": "client_user"}
    path = f"/organizations/{eng.client.id}/invitations"
    assert eng.client_admin.post(path, json=invite).status_code == 201
    assert refusal(step(db, second, row["id"])) == (409, "platform_admin.has_access")
    # Approved first, access afterwards: it cannot be accepted.
    db.execute(
        text("UPDATE memberships SET is_active = false WHERE user_id = :u"), {"u": person.user.id}
    )
    db.commit()
    assert step(db, second, row["id"]).status_code == 204
    db.execute(
        text("UPDATE memberships SET is_active = true WHERE user_id = :u"), {"u": person.user.id}
    )
    db.commit()
    r = person.post("/users/me/platform-admin/accept", json=proof(db, person))
    assert refusal(r) == (409, "platform_admin.has_access")
    assert not is_admin(db, person.user)


def test_a_proposal_of_somebody_who_is_no_longer_an_administrator(
    privileged: Any,  # noqa: F811
    roots: tuple[LoggedIn, LoggedIn],
    person: LoggedIn,
    db: Session,
) -> None:
    first, second = roots
    third = privileged(None, None, platform_admin=True)
    propose(db, first, email=person.user.email)
    row = waiting(second)
    assert end(db, third, first.user).status_code == 204
    assert refusal(step(db, second, row["id"])) == (409, "platform_admin.proposer_left")


def test_refused_withdrawn_declined_and_expired(
    roots: tuple[LoggedIn, LoggedIn],
    person: LoggedIn,
    db: Session,
) -> None:
    first, second = roots
    accept = "/users/me/platform-admin/accept"

    def start(approved: bool = False) -> str:
        assert propose(db, first, email=person.user.email).status_code == 201
        row = waiting(first)
        if approved:
            assert step(db, second, row["id"]).status_code == 204
        return str(row["id"])

    refused = start()
    assert second.post(f"{BASE}/{refused}/refuse", json={"reason": WHY}).status_code == 204
    assert second.post(f"{BASE}/{refused}/refuse", json={}).status_code == 409
    withdrawn = start(approved=True)
    assert first.post(f"{BASE}/{withdrawn}/refuse", json={}).status_code == 204
    assert person.post(accept, json=proof(db, person)).status_code == 404
    start(approved=True)
    assert person.post("/users/me/platform-admin/decline").status_code == 204
    late = start(approved=True)
    db.execute(
        update(PlatformAdminGrant)
        .where(PlatformAdminGrant.id == uuid.UUID(late))
        .values(expires_at=utcnow() - timedelta(minutes=1))
    )
    db.commit()
    assert person.post(accept, json=proof(db, person)).status_code == 404
    assert first.get(BASE).json()["proposals"] == []
    assert platform_admins.expire(db) == [uuid.UUID(late)]
    assert platform_admins.expire(db) == []
    past = first.get(BASE).json()["past"]
    assert [p["outcome"] for p in past] == ["expired", "declined", "withdrawn", "refused"]
    assert not is_admin(db, person.user)
    assert person.get("/users/me/platform-admin/accept").status_code in (404, 405)


def test_taking_it_back(
    roots: tuple[LoggedIn, LoggedIn],
    db: Session,
    mails: Mails,  # noqa: F811
) -> None:
    first, second = roots
    r = second.post(f"{BASE}/users/{first.user.id}/end", json=proof(db, second))
    assert r.status_code == 422  # a reason
    assert is_admin(db, first.user)
    r = end(db, second, first.user)
    assert r.status_code == 204, r.text
    assert not is_admin(db, first.user) and first.user.is_active
    assert first.get("/users/me").status_code == 401
    assert (first.user.email, "platform_admin_ended") in [(to, n) for to, n, _ in mails]
    (past,) = second.get(BASE).json()["past"]
    assert (past["outcome"], past["reason"], past["closed_by"]["id"]) == (
        "ended",
        WHY,
        str(second.user.id),
    )
    assert refusal(end(db, second, second.user)) == (409, "admin.last_platform_admin")
    assert is_admin(db, second.user)
    assert refusal(end(db, second, first.user)) == (409, "platform_admin.not_one")


def test_giving_it_up(roots: tuple[LoggedIn, LoggedIn], db: Session) -> None:
    first, second = roots
    assert end(db, first, first.user).status_code == 204
    assert not is_admin(db, first.user)
    (row,) = told(db, second.user, Kind.PLATFORM_ADMIN_CHANGED)
    assert row.params["change"] == "ended"
    own = db.scalars(select(AuditEvent).where(AuditEvent.action == "platform_admin.end")).one()
    assert own.details["own_wish"] is True


def test_an_inactive_administrator_does_not_count(
    roots: tuple[LoggedIn, LoggedIn], db: Session
) -> None:
    first, second = roots
    first.user.is_active = False
    db.commit()
    assert second.get(BASE).json()["can_propose"] is False
    assert refusal(end(db, second, second.user)) == (409, "admin.last_platform_admin")


def test_an_organisation_cannot_have_a_platform_administrator(
    roots: tuple[LoggedIn, LoggedIn],
    make_org: Any,
    privileged: Any,  # noqa: F811
    db: Session,
    mails: Mails,  # noqa: F811
) -> None:
    org = make_org(OrganizationKind.CLIENT)
    admin = privileged(org, Role.CLIENT_ADMIN)
    body = {"email": roots[0].user.email, "full_name": "X Y", "role": "client_user"}
    for path in ("invitations", "members"):
        extra = {"initial_password": PASSWORD} if path == "members" else {}
        r = admin.post(f"/organizations/{org.id}/{path}", json={**body, **extra})
        assert refusal(r) == (409, "invitation.account_unavailable"), path
        assert "platform" not in r.text.lower()
    assert (
        db.scalars(select(UserToken).where(UserToken.purpose == TokenPurpose.INVITATION)).all()
        == []
    )


def test_the_command_line_is_recorded_and_told(
    roots: tuple[LoggedIn, LoggedIn],
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "get_sessionmaker", lambda: lambda: db)
    monkeypatch.setattr(cli, "_read_password", lambda: PASSWORD)
    monkeypatch.setattr(db, "close", lambda: None)
    cli.create_platform_admin("third@example.com", "Third Admin")
    grant = db.scalars(select(PlatformAdminGrant)).one()
    assert (grant.via, grant.outcome) == ("command_line", None) and grant.accepted_at is not None
    for root in roots:
        (row,) = told(db, root.user, Kind.PLATFORM_ADMIN_CHANGED)
        assert row.params["change"] == "command_line"
        assert "Third Admin" in str(root.get("/notifications").json())


def test_the_organisations_see_none_of_it(
    roots: tuple[LoggedIn, LoggedIn],
    person: LoggedIn,
    eng: Engagement,  # noqa: F811
    db: Session,
) -> None:
    propose(db, roots[0], email=person.user.email)
    step(db, roots[1], waiting(roots[0])["id"])
    for s, org in ((eng.client_admin, eng.client), (eng.lead, eng.provider)):
        assert not [e for e in log(s, org) if e["action"].startswith("platform_admin")]


def test_an_administrator_of_then_is_not_named_to_an_organisation_later(
    earlier: Any,  # noqa: F811
    roots: tuple[LoggedIn, LoggedIn],
    eng: Engagement,  # noqa: F811
    db: Session,
) -> None:
    """Events from before Sprint 20 do not say who was an administrator."""
    first, second = roots
    first.user.full_name = "Root Person"
    e = earlier(
        "admin.user_deactivate",
        actor_user_id=first.user.id,
        actor_email=first.user.email,
        organization_id=eng.client.id,
        target_type="user",
        target_id=str(eng.client_user.user.id),
    )
    db.execute(
        update(User).where(User.id == first.user.id).values(created_at=utcnow() - timedelta(days=9))
    )
    db.commit()
    db.expire_all()

    def shown() -> dict[str, Any]:
        return next(x for x in log(eng.client_admin, eng.client) if x["id"] == e.id)

    before = shown()
    assert "Root Person" not in str(before)
    assert end(db, second, first.user).status_code == 204
    db.expire_all()
    after = shown()
    assert after["actor_name"] == before["actor_name"]
    assert "Root Person" not in str(after) and first.user.email not in str(after)


def test_a_removed_person_leaves_no_name(
    roots: tuple[LoggedIn, LoggedIn], person: LoggedIn, db: Session
) -> None:
    propose(db, roots[0], email=person.user.email)
    record_event(
        db,
        action="user.name_change",
        outcome="success",
        actor_user_id=person.user.id,
        details={"from": "Mara Veche", "to": "Mara Ilie"},
    )
    db.flush()
    assert "Mara Veche" in earlier_names.values(db, person.user)
    platform_admins.person_removed(db, person.user)
    db.expire_all()
    row = db.scalars(select(PlatformAdminGrant)).one()
    assert row.outcome == "ended" and row.email is None and row.full_name is None
    assert removal.active_platform_admins  # the guard of Sprint 19 is still there


def test_sessions_of_whoever_ended_are_closed(
    roots: tuple[LoggedIn, LoggedIn], db: Session
) -> None:
    end(db, roots[1], roots[0].user)
    open_ = select(UserSession).where(
        UserSession.user_id == roots[0].user.id, UserSession.revoked_at.is_(None)
    )
    assert db.scalars(open_).all() == []
