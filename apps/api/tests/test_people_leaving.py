"""Sprint 19 — leaving an organisation: open work is listed and handed over; invitations
nobody accepted are taken back; technical data has a term."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind, TokenPurpose
from app.core.config import get_settings
from app.core.rbac import OrganizationKind, Role
from app.db.base import utcnow
from app.models import (
    Audit,
    AuditRisk,
    AuditTask,
    AuditTaskEvent,
    AuditTeamMember,
    ClientFix,
    ClientRisk,
    DocumentRequest,
    DocumentRequestEvent,
    LibraryDocument,
    LibraryEvent,
    Membership,
    MembershipDeparture,
    Notification,
    Remediation,
    RemediationEvent,
    RiskEvent,
    User,
    UserSession,
    UserToken,
)
from app.services import account_tokens
from app.services.people import open_work, terms
from tests.conftest import API, LoggedIn
from tests.test_access_after_leaving import REASON, last_event, mine
from tests.test_audits import Engagement, create_audit, eng, privileged, today  # noqa: F401
from tests.test_dashboards_volume import fill, methodology  # noqa: F401
from tests.test_library import new_doc
from tests.test_operations import new_request, new_task, team_add


def url(e: Any, user: User, rest: str) -> str:
    return f"/organizations/{e.id}/members/{user.id}/{rest}"


def code(r: Any) -> str:
    return str(r.json()["error"]["code"])


@pytest.fixture
def busy(
    eng: Engagement,  # noqa: F811
    db: Session,
    privileged: Any,  # noqa: F811
    methodology: uuid.UUID,  # noqa: F811
) -> dict[str, Any]:
    """A client member with something of every kind in their name, and two colleagues."""
    e, me = eng, eng.client_user.user
    second = privileged(e.client, Role.CLIENT_ADMIN)
    reviewer = privileged(e.provider, Role.AUDITOR)
    aid = create_audit(e)["id"]
    new_request(e, aid, title="Policies", assignee_user_id=str(me.id))
    fill(db, e, reviewer, methodology, range(1), 4)
    db.execute(update(AuditRisk).values(owner_user_id=me.id))
    db.execute(update(ClientRisk).values(owner_user_id=me.id))
    db.execute(update(ClientFix).values(owner_user_id=me.id))
    db.execute(update(Remediation).values(owner_user_id=me.id))
    new_doc(e.client_admin, e.client.id, title="Backup policy", owner_user_id=str(me.id))
    at = utcnow() + timedelta(days=5)
    r = e.lead.post(
        f"/audits/{aid}/calendar",
        json={
            "kind": "opening_meeting",
            "title": "Kick-off",
            "visibility": "engagement",
            "timezone": "Europe/Bucharest",
            "starts_at": at.isoformat(),
            "ends_at": (at + timedelta(hours=1)).isoformat(),
            "attendee_ids": [str(me.id)],
        },
    )
    assert r.status_code == 201, r.text
    db.commit()
    return {"second": second, "aid": aid, "reviewer": reviewer}


CLIENT_KINDS = {k.key for k in open_work.KINDS if OrganizationKind.CLIENT in k.sides}


def test_the_list_shows_every_kind_and_the_successor_gets_it(
    eng: Engagement,  # noqa: F811
    db: Session,
    busy: dict[str, Any],
) -> None:
    e, me, second = eng, eng.client_user.user, busy["second"].user
    r = e.client_admin.get(url(e.client, me, "open-work"))
    assert r.status_code == 200, r.text
    seen = {k["kind"]: k for k in r.json()["kinds"]}
    # Questionnaires have their own test below; everything else is in this engagement.
    assert set(seen) == CLIENT_KINDS - {"questionnaires"}
    assert r.json()["total"] == sum(k["count"] for k in seen.values())
    assert seen["requests"]["items"][0]["title"] == "Policies" and not r.json()["last_admin"]
    assert e.client_user.get(url(e.client, me, "open-work")).status_code == 403
    assert e.lead.get(url(e.client, me, "open-work")).status_code == 404

    everything = {kind: str(second.id) for kind in CLIENT_KINDS}
    r = e.client_admin.post(url(e.client, me, "leave"), json={"successors": everything})
    assert r.status_code == 200, r.text
    for item in r.json()["items"]:
        assert item["given"] == item["count"] == seen[item["kind"]]["count"], item
        assert item["successor"]["id"] == str(second.id)
    db.expire_all()
    assert open_work.of(db, e.client, me.id) == {}
    assert {k: len(v) for k, v in open_work.of(db, e.client, second.id).items()} == {
        k: v["count"] for k, v in seen.items()
    }
    # Access ended at once, and the histories say who had it before.
    assert e.client_user.get(f"/audits/{busy['aid']}").status_code == 404
    for model in (DocumentRequestEvent, RemediationEvent, RiskEvent, LibraryEvent):
        found = db.scalars(select(model).where(model.action == "handover")).all()  # type: ignore[attr-defined]
        assert found and all(str(me.id) in str(x.details) for x in found), model
    kept = db.scalars(select(MembershipDeparture)).one()
    assert kept.user_id == me.id and {i["kind"] for i in kept.items} == set(seen)
    assert last_event(db, "membership.leave").details["departure_id"] == str(kept.id)
    # One message for the successor, not one for every item; nothing was left behind.
    assert len(mine(db, second, NotificationKind.WORK_HANDED_OVER)) == 1
    assert not db.scalars(
        select(Notification).where(Notification.kind == NotificationKind.WORK_WITHOUT_OWNER)
    ).all()
    for kind in (NotificationKind.CLIENT_RISK_ASSIGNED, NotificationKind.CLIENT_FIX_ASSIGNED):
        assert mine(db, second, kind) == []


def test_without_a_successor_those_responsible_are_told(
    eng: Engagement,  # noqa: F811
    db: Session,
    busy: dict[str, Any],
) -> None:
    e, me = eng, eng.client_user.user
    r = e.client_admin.post(url(e.client, me, "leave"), json={})
    assert r.status_code == 200, r.text
    assert all(i["given"] == 0 and i["successor"] is None for i in r.json()["items"])
    db.expire_all()
    assert open_work.of(db, e.client, me.id) == {}
    named = select(DocumentRequest).where(DocumentRequest.assignee_user_id == me.id)
    assert db.scalars(named).all() == []
    owned = select(LibraryDocument).where(LibraryDocument.owner_user_id == me.id)
    assert db.scalars(owned).all() == []
    kind = NotificationKind.WORK_WITHOUT_OWNER
    # The other administrator, not whoever did it; and the leads of the audits.
    assert len(mine(db, busy["second"].user, kind)) == 1
    assert mine(db, e.client_admin.user, kind) == [] and len(mine(db, e.lead.user, kind)) == 1
    text = " ".join(str(n.params) for n in mine(db, busy["second"].user, kind))
    assert me.full_name not in text and me.email not in text


def test_a_questionnaire_is_handed_over(
    eng: Engagement,  # noqa: F811
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    from app.core.questionnaires import QuestionnaireStatus
    from app.models import AuditQuestionnaire
    from tests.test_questionnaires import new_template, publish, send

    template = publish(eng.lead, new_template(eng.lead, eng.provider.id))
    aid = create_audit(eng)["id"]
    q = send(
        eng,
        aid,
        template["id"],
        assignee_user_id=str(eng.client_user.user.id),
    )
    second = privileged(eng.client, Role.CLIENT_ADMIN)
    me = eng.client_user.user
    found = db.get(AuditQuestionnaire, uuid.UUID(q["id"]))
    assert found is not None and found.status == QuestionnaireStatus.SENT
    seen = second.get(url(eng.client, me, "open-work")).json()
    assert [k["kind"] for k in seen["kinds"]] == ["questionnaires"]
    r = second.post(
        url(eng.client, me, "leave"),
        json={"successors": {"questionnaires": str(eng.client_admin.user.id)}},
    )
    assert r.status_code == 200, r.text
    db.expire_all()
    assert found.assignee_user_id == eng.client_admin.user.id


def test_an_auditor_leaves_the_firm(
    eng: Engagement,  # noqa: F811
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    """The lead and the places in teams first, so that the successor can take the tasks."""
    e = eng
    boss = privileged(e.provider, Role.ORG_ADMIN)
    new = privileged(e.provider, Role.LEAD_AUDITOR)
    mine_, theirs = create_audit(e)["id"], create_audit(e)["id"]
    db.execute(
        update(Audit).where(Audit.id == uuid.UUID(theirs)).values(lead_auditor_id=boss.user.id)
    )
    db.execute(
        update(AuditTeamMember)
        .where(AuditTeamMember.audit_id == uuid.UUID(theirs))
        .values(user_id=boss.user.id)
    )
    db.add(AuditTeamMember(audit_id=uuid.UUID(theirs), user_id=e.lead.user.id, role="auditor"))
    db.commit()
    db.expire_all()
    new_task(e, mine_, assignee_user_id=str(e.lead.user.id))
    seen = boss.get(url(e.provider, e.lead.user, "open-work")).json()
    assert {k["kind"]: k["count"] for k in seen["kinds"]} == {"lead": 1, "places": 1, "tasks": 1}
    r = boss.post(
        url(e.provider, e.lead.user, "leave"),
        json={"successors": {k: str(new.user.id) for k in ("lead", "places", "tasks")}},
    )
    assert r.status_code == 200, r.text
    assert all(i["given"] == 1 for i in r.json()["items"]), r.json()
    db.expire_all()
    audit = db.get(Audit, uuid.UUID(mine_))
    assert audit is not None and audit.lead_auditor_id == new.user.id
    task = db.scalars(select(AuditTask)).one()
    assert task.assignee_user_id == new.user.id
    assert db.scalars(select(AuditTaskEvent).where(AuditTaskEvent.action == "handover")).one()
    places = {
        (m.user_id, m.role.value): m.status.value
        for m in db.scalars(
            select(AuditTeamMember).where(AuditTeamMember.audit_id == uuid.UUID(theirs))
        )
    }
    assert places[(e.lead.user.id, "auditor")] == "withdrawn"
    assert places[(new.user.id, "auditor")] == "active"


def test_an_audit_keeps_its_lead_when_nobody_takes_it(
    eng: Engagement,  # noqa: F811
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    boss = privileged(eng.provider, Role.ORG_ADMIN)
    other = privileged(eng.provider, Role.ORG_ADMIN)
    viewer = privileged(eng.provider, Role.VIEWER)
    aid = create_audit(eng)["id"]
    r = boss.post(
        url(eng.provider, eng.lead.user, "leave"),
        json={"successors": {"lead": str(viewer.user.id)}},  # may not lead an audit
    )
    assert r.status_code == 200 and r.json()["items"][0]["given"] == 0
    db.expire_all()
    audit = db.get(Audit, uuid.UUID(aid))
    assert audit is not None and audit.lead_auditor_id == eng.lead.user.id
    assert len(mine(db, other.user, NotificationKind.WORK_WITHOUT_OWNER)) == 1
    # Still listed, so it can be handed over later, although the person has left.
    seen = boss.get(url(eng.provider, eng.lead.user, "open-work")).json()
    assert [k["kind"] for k in seen["kinds"]] == ["lead"]
    r = boss.post(
        url(eng.provider, eng.lead.user, "leave"),
        json={"successors": {"lead": str(eng.auditor.user.id)}},
    )
    assert r.status_code == 200 and r.json()["items"][0]["given"] == 1


def test_who_may_and_to_whom(
    eng: Engagement,  # noqa: F811
    db: Session,
    make_org: Any,
    make_user: Any,
    privileged: Any,  # noqa: F811
) -> None:
    e, me = eng, eng.client_user.user
    where = url(e.client, me, "leave")
    stranger = make_user(make_org(OrganizationKind.CLIENT), Role.CLIENT_ADMIN)
    for bad in (stranger.id, me.id, e.lead.user.id, uuid.uuid4()):
        r = e.client_admin.post(where, json={"successors": {"requests": str(bad)}})
        assert r.status_code == 422 and code(r) == "departure.invalid_successor", bad
    r = e.client_admin.post(where, json={"successors": {"nothing": None}})
    assert r.status_code == 422
    assert e.client_user.post(where, json={}).status_code == 403
    assert e.lead.post(where, json={}).status_code == 404
    assert (
        e.client_admin.post(url(e.client, e.client_admin.user, "leave"), json={}).status_code == 403
    )
    # The last administrator: only the platform, with a reason.
    root = privileged(None, None, platform_admin=True)
    admin = url(e.client, e.client_admin.user, "leave")
    r = root.post(admin, json={})
    assert r.status_code == 409 and code(r) == "membership.last_admin"
    assert root.get(url(e.client, e.client_admin.user, "open-work")).json()["last_admin"] is True
    assert root.post(admin, json={"reason": REASON}).status_code == 200
    assert last_event(db, "membership.leave").details["reason"] == REASON


def test_ending_access_for_a_while_tells_but_hands_nothing_over(
    eng: Engagement,  # noqa: F811
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    second = privileged(eng.client, Role.CLIENT_ADMIN)
    me = eng.client_user.user
    aid = create_audit(eng)["id"]
    new_request(eng, aid, assignee_user_id=str(me.id))
    r = eng.client_admin.patch(
        f"/organizations/{eng.client.id}/members/{me.id}", json={"is_active": False}
    )
    assert r.status_code == 200
    assert len(mine(db, second.user, NotificationKind.WORK_WITHOUT_OWNER)) == 1
    assert db.scalars(select(DocumentRequest)).one().assignee_user_id == me.id


def test_somebody_who_left_the_firm_gets_no_new_task(
    eng: Engagement,  # noqa: F811
    db: Session,
) -> None:
    aid = create_audit(eng)["id"]
    team_add(eng, aid, eng.auditor.user.id, "auditor")
    db.execute(
        update(Membership).where(Membership.user_id == eng.auditor.user.id).values(is_active=False)
    )
    db.commit()
    r = eng.lead.post(
        f"/audits/{aid}/tasks",
        json={
            "title": "Review",
            "priority": "high",
            "assignee_user_id": str(eng.auditor.user.id),
        },
    )
    assert r.status_code == 422


def test_departures_are_append_only(eng: Engagement, db: Session) -> None:  # noqa: F811
    db.add(
        MembershipDeparture(
            organization_id=eng.client.id,
            user_id=eng.client_user.user.id,
            actor_user_id=eng.client_admin.user.id,
        )
    )
    db.flush()
    for change in (update(MembershipDeparture).values(items=[]),):
        with pytest.raises(DBAPIError), db.begin_nested():
            db.execute(change)


# ---------------------------------------------------------------- invitations


def invite(s: LoggedIn, org: Any, email: str) -> Any:
    r = s.post(
        f"/organizations/{org.id}/invitations",
        json={"email": email, "full_name": "Nora Never", "role": "viewer"},
    )
    assert r.status_code == 201, r.text
    return r.json()


def take_back(s: LoggedIn, org: Any, user_id: Any) -> Any:
    return s.client.delete(
        f"{API}/organizations/{org.id}/invitations/{user_id}", headers=s.headers()
    )


def test_an_invitation_nobody_accepted_goes_with_its_account(
    eng: Engagement,  # noqa: F811
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    boss = privileged(eng.client, Role.ORG_ADMIN)
    uid = uuid.UUID(invite(boss, eng.client, "nora.never@example.com")["user_id"])
    assert take_back(eng.client_user, eng.client, uid).status_code == 403
    assert take_back(eng.lead, eng.client, uid).status_code == 404
    first = take_back(boss, eng.client, uid)
    assert first.status_code == 204
    db.expire_all()
    assert db.get(User, uid) is None
    assert take_back(boss, eng.client, uid).status_code == 404
    # Invited to a second organisation too: the account stays there, and nobody is told.
    uid = uuid.UUID(invite(boss, eng.client, "nora.never@example.com")["user_id"])
    other = make_org(OrganizationKind.CLIENT)
    db.add(Membership(user_id=uid, organization_id=other.id, role="viewer"))
    db.commit()
    second = take_back(boss, eng.client, uid)
    assert (second.status_code, second.content) == (first.status_code, first.content)
    db.expire_all()
    left = db.scalars(select(Membership).where(Membership.user_id == uid)).all()
    assert [m.organization_id for m in left] == [other.id]
    assert "never" not in str(last_event(db, "invitation.cancel").details).lower()


def test_an_accepted_or_named_account_is_not_deleted(
    eng: Engagement,  # noqa: F811
    db: Session,
) -> None:
    r = take_back(eng.client_admin, eng.client, eng.client_user.user.id)
    assert r.status_code == 409 and code(r) == "invitation.already_accepted"
    uid = uuid.UUID(invite(eng.client_admin, eng.client, "nora.never@example.com")["user_id"])
    aid = create_audit(eng)["id"]
    db.execute(update(Audit).where(Audit.id == uuid.UUID(aid)).values(created_by_user_id=uid))
    db.commit()
    r = take_back(eng.client_admin, eng.client, uid)
    assert r.status_code == 409 and code(r) == "invitation.person_named"
    assert db.get(User, uid) is not None


# ---------------------------------------------------------------- terms


def test_technical_data_goes_after_its_term(
    eng: Engagement,  # noqa: F811
    db: Session,
    make_user: Any,
) -> None:
    now = utcnow()
    days = get_settings().technical_data_days
    old, recent = now - timedelta(days=days + 1), now - timedelta(days=days - 1)
    user = make_user(eng.client, Role.VIEWER)
    invited = make_user(eng.client, Role.VIEWER)

    def session(ended: Any, expires: Any) -> uuid.UUID:
        s = UserSession(
            user_id=user.id,
            token_hash=uuid.uuid4().hex * 2,
            csrf_token_hash="0" * 64,
            created_at=old,
            last_seen_at=old,
            expires_at=expires,
            revoked_at=ended,
            ip_address="192.0.2.1",
        )
        db.add(s)
        db.flush()
        return s.id

    def token(who: User, purpose: TokenPurpose, used: Any, expires: Any) -> uuid.UUID:
        account_tokens.issue(db, who, purpose)
        t = db.scalars(
            select(UserToken)
            .where(UserToken.user_id == who.id)
            .order_by(UserToken.created_at.desc())
        ).first()
        assert t is not None
        t.used_at, t.expires_at = used, expires
        db.flush()
        return t.id

    later = now + timedelta(hours=1)
    gone = {session(old, later), session(None, old)}
    stay = {session(recent, later), session(None, recent), session(None, later)}
    reset, invitation = TokenPurpose.PASSWORD_RESET, TokenPurpose.INVITATION
    gone_t = {token(user, reset, old, old), token(user, reset, None, old)}
    stay_t = {token(user, reset, recent, recent), token(invited, invitation, None, old)}
    counts = terms.purge(db)
    assert counts["sessions"] >= 2 and counts["links"] >= 2
    left = set(db.scalars(select(UserSession.id)))
    assert not gone & left and stay <= left
    left_t = set(db.scalars(select(UserToken.id)))
    assert not gone_t & left_t and stay_t <= left_t
    assert terms.never_accepted(db, invited)
    # The people signed in now are still signed in.
    assert eng.lead.get("/users/me").status_code == 200
