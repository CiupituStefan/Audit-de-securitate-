"""Sprint 20 — who reads what in the security log.

What the kinds of events are and who may see each: ``tests/test_security_log_kinds.py``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.context import RequestContext
from app.core.rbac import OrganizationKind, Role
from app.db.base import utcnow
from app.models import AuditEvent, AuditEventOrganization, Membership, Organization, User
from app.services.audit import record_event
from tests.conftest import PASSWORD, LoggedIn, owner_role
from tests.test_audits import (  # noqa: F401
    SCOPE,
    Engagement,
    approve_scope,
    approved_authorization,
    create_audit,
    eng,
    link,
    make_asset,
    privileged,
)
from tests.test_data_export import code_for
from tests.test_documents_av import PDF
from tests.test_operations import _conv, new_request, new_task, upload, vuln_env  # noqa: F401

FROM_HOME = RequestContext("r-1", "203.0.113.7", "Firefox at home")


def log(s: LoggedIn, org: Organization | uuid.UUID, **params: Any) -> list[dict[str, Any]]:
    oid = getattr(org, "id", org)
    r = s.get(f"/organizations/{oid}/audit-events", params={"limit": 200, **params})
    assert r.status_code == 200, r.text
    return list(r.json())


def actions(events: list[dict[str, Any]]) -> list[str]:
    return [e["action"] for e in events]


@pytest.fixture
def earlier(db: Session) -> Iterator[Any]:
    """Events as they were kept before migration 0025: without whom they are about."""

    def make(action: str, **kw: Any) -> AuditEvent:
        event = AuditEvent(action=action, outcome=kw.pop("outcome", "success"), **kw)
        db.add(event)
        db.flush()
        with owner_role(db):
            db.execute(
                text("UPDATE security_log_state SET last_event_id = :n"),
                {"n": db.scalar(select(func.max(AuditEvent.id)))},
            )
        db.expire_all()
        return event

    yield make


def leave(db: Session, org: Organization, user: User, at: datetime | None = None) -> None:
    row = db.scalar(
        select(Membership).where(
            Membership.organization_id == org.id, Membership.user_id == user.id
        )
    )
    assert row is not None
    row.is_active, row.deactivated_at = False, at or utcnow()
    db.flush()


def sign_in(db: Session, user: User, outcome: str = "success") -> AuditEvent:
    event = record_event(
        db,
        action="auth.login",
        outcome=outcome,  # type: ignore[arg-type]
        ctx=FROM_HOME,
        actor_user_id=user.id,
        actor_email=user.email,
    )
    db.flush()
    return event


# --------------------------------------------------------------------------- the defects


def test_a_former_members_sign_ins_are_not_shown(
    eng: Engagement, db: Session, make_org: Any
) -> None:  # noqa: F811,E501
    """R114. What was done while they had access stays; what they do since is not ours."""
    left, elsewhere = eng.client_user.user, make_org()
    db.add(Membership(user_id=left.id, organization_id=elsewhere.id, role=Role.CLIENT_ADMIN))
    db.flush()
    before = sign_in(db, left)
    leave(db, eng.client, left)
    after, failed = sign_in(db, left), sign_in(db, left, "failure")

    ids = {e["id"] for e in log(eng.client_admin, eng.client)}
    assert before.id in ids
    assert not ids & {after.id, failed.id}
    dashboard = eng.client_admin.get(f"/organizations/{eng.client.id}/dashboard").json()
    assert dashboard["failed_logins_24h"] == 0
    # The organisation where they still are does see them, those of today included.
    theirs = {
        a.organization_id
        for a in db.scalars(
            select(AuditEventOrganization).where(AuditEventOrganization.event_id == after.id)
        )
    }
    assert theirs == {elsewhere.id}


def test_earlier_sign_ins_are_shown_for_the_time_of_the_access(
    eng: Engagement,  # noqa: F811
    db: Session,
    earlier: Any,
) -> None:
    user, now = eng.client_user.user, utcnow()
    member = db.scalar(select(Membership).where(Membership.user_id == user.id))
    assert member is not None
    member.created_at = now - timedelta(days=30)
    leave(db, eng.client, user, now - timedelta(days=10))
    who = {"actor_user_id": user.id, "actor_email": user.email}
    joined_later = earlier("auth.login", occurred_at=now - timedelta(days=40), **who)
    inside = earlier("auth.login", occurred_at=now - timedelta(days=20), **who)
    gone = earlier("auth.login", occurred_at=now - timedelta(days=5), **who)
    ids = {e["id"] for e in log(eng.client_admin, eng.client)}
    assert inside.id in ids and not ids & {joined_later.id, gone.id}

    # Given access again: the time between is not known to be theirs.
    member.is_active, member.deactivated_at = True, None
    earlier(
        "membership.reactivate",
        occurred_at=now - timedelta(days=2),
        organization_id=eng.client.id,
        target_type="user",
        target_id=str(user.id),
    )
    back = earlier("auth.login", occurred_at=now - timedelta(days=1), **who)
    ids = {e["id"] for e in log(eng.client_admin, eng.client)}
    assert back.id in ids and gone.id not in ids


def test_what_is_confirmed_for_an_own_account_no_organisation_sees(
    eng: Engagement,  # noqa: F811
    db: Session,
) -> None:
    """R115: somebody who asks for the removal of their account is not told on."""
    user = eng.client_user.user
    for password, code in (("wrong", 400), (PASSWORD, 201)):
        body = {"password": password, "code": code_for(db, user), "reason": "I changed my job"}
        r = eng.client_user.post("/users/me/personal-data/removal", json=body)
        assert r.status_code == code, r.text
    kept = db.scalars(select(AuditEvent.action).where(AuditEvent.actor_user_id == user.id)).all()
    assert kept.count("auth.identity_confirm") == 2 and "person.removal_request" in kept
    assert not [e for e in log(eng.client_admin, eng.client) if e["action"].startswith("person.")]
    assert "auth.identity_confirm" not in actions(log(eng.client_admin, eng.client))
    # For something of the organisation's, it is shown.
    record_event(
        db,
        action="auth.identity_confirm",
        outcome="success",
        actor_user_id=user.id,
        organization_id=eng.client.id,
        details={"for": "data_export.request"},
    )
    db.flush()
    assert "auth.identity_confirm" in actions(log(eng.client_admin, eng.client))


def test_the_client_does_not_read_the_audit_teams_work_in_the_history(
    vuln_env: Any,  # noqa: F811
    db: Session,
) -> None:
    """R118: a vulnerability that is not confirmed, an internal conversation, a task."""
    env = vuln_env
    e, aid = env.e, env.audit_id
    env.correlate()
    task = new_task(e, aid, title="Internal: check the firewall")
    r = e.lead.post(f"/audits/{aid}/conversations", json=_conv("audit", aid, internal=True))
    assert r.status_code == 201, r.text
    base = f"/audits/{aid}/conversations/{r.json()['id']}"
    r = e.lead.post(f"{base}/attachments", files={"file": ("plan.pdf", PDF, "application/pdf")})
    assert r.status_code == 201, r.text
    file = r.json()["id"]
    r = e.lead.post(f"{base}/messages", json={"body": "See the plan", "attachment_ids": [file]})
    assert r.status_code == 201, r.text
    assert e.lead.get(f"{base}/attachments/{file}/download").status_code == 200
    request = new_request(e, aid)

    def history(s: LoggedIn) -> list[dict[str, Any]]:
        out = s.get(f"/audits/{aid}/history", params={"limit": 200})
        assert out.status_code == 200, out.text
        return list(out.json())

    team, client = history(e.lead), history(e.client_admin)
    internal = {
        "vuln.correlate",
        "task.create",
        "conversation.open",
        "conversation.upload",
        "conversation.download",
        "document.scan",
    }
    assert internal <= set(actions(team))
    assert not internal & set(actions(client)), actions(client)
    assert {"audit.create", "request.create"} <= set(actions(client))
    assert task["id"] not in str(client) and request["id"]
    # In its own log and in its copy of the data, the same.
    assert not internal & set(actions(log(e.client_admin, e.client)))


# --------------------------------------------------------------------------- the client


@pytest.fixture
def worked(eng: Engagement, db: Session) -> dict[str, Any]:  # noqa: F811
    """An audit in which the firm handled the client's data and also worked for itself."""
    aid = create_audit(eng)["id"]
    approve_scope(eng, aid)
    asset = make_asset(eng.client_admin, eng.client)
    authorization = approved_authorization(eng, aid, [asset["id"]])
    r = eng.lead.post(
        f"/audits/{aid}/team", json={"user_id": str(eng.auditor.user.id), "role": "auditor"}
    )
    assert r.status_code == 201, r.text
    request = new_request(eng, aid)
    r = upload(eng.client_admin, aid, request["id"])
    assert r.status_code == 201, r.text
    base = f"/audits/{aid}/requests/{request['id']}/files/{r.json()['id']}"
    r = eng.auditor.get(f"{base}/download")
    assert r.status_code == 200, r.text
    new_task(eng, aid)
    return {"id": aid, "authorization": authorization, "asset": asset}


def test_the_client_sees_what_the_firm_did_with_its_data(
    eng: Engagement,  # noqa: F811
    worked: dict[str, Any],
) -> None:
    """R116, and nothing of who from where."""
    events = log(eng.client_admin, eng.client)
    shown = next(e for e in events if e["action"] == "request.download")
    assert shown["what"] == "Descărcarea unui fișier dintr-o solicitare"
    assert shown["category"] == "files" and shown["outcome"] == "success"
    assert shown["actor_kind"] == "person"
    assert shown["actor_name"] == eng.auditor.user.full_name
    assert shown["actor_organization"] == "Audit Firm"
    assert shown["audit_id"] == worked["id"] and shown["audit_reference"].startswith("AUD-")
    assert shown["actor_email"] is shown["ip_address"] is shown["browser"] is None
    assert "authorization.submit" in actions(events) or "authorization.create" in actions(events)
    assert "team.add" in actions(events)
    assert not {"task.create", "audit.update"} & set(actions(events))
    # Its own people as before, with address and browser.
    own = next(e for e in events if e["action"] == "request.upload")
    assert own["actor_email"] == eng.client_admin.user.email
    assert own["ip_address"] and own["browser"]
    assert own["actor_organization"] is None

    # The firm keeps its own log, with its task; the client's sign-ins are not there.
    firm = log(eng.lead, eng.provider)
    assert "task.create" in actions(firm)
    assert eng.client_admin.user.email not in str(firm)


def test_other_organisations_and_roles_see_nothing(
    eng: Engagement,  # noqa: F811
    worked: dict[str, Any],
    make_org: Any,
    privileged: Any,  # noqa: F811
    db: Session,
) -> None:
    eng.auditor.user.full_name = "Ana Auditorescu"
    db.flush()
    assert "Ana Auditorescu" in str(log(eng.client_admin, eng.client))
    other = make_org(OrganizationKind.CLIENT, name="Other Client")
    link(db, eng.provider, other)
    admin = privileged(other, Role.CLIENT_ADMIN)
    events = log(admin, other)
    assert worked["id"] not in str(events)
    assert "Ana Auditorescu" not in str(events)
    for path in ("audit-events", "audit-events/filters"):
        assert admin.get(f"/organizations/{eng.client.id}/{path}").status_code == 404
        assert eng.client_user.get(f"/organizations/{eng.client.id}/{path}").status_code == 403
        assert eng.auditor.get(f"/organizations/{eng.provider.id}/{path}").status_code == 403
        assert eng.lead.get(f"/organizations/{eng.client.id}/{path}").status_code == 404


def test_a_platform_administrator_is_shown_without_a_name(
    eng: Engagement,  # noqa: F811
    privileged: Any,  # noqa: F811
    db: Session,
) -> None:
    root = privileged(None, None, platform_admin=True)
    root.user.full_name = "Radu Platformescu"
    db.flush()
    r = root.patch(f"/admin/organizations/{eng.client.id}", json={"name": "Acme Client SRL"})
    assert r.status_code == 200, r.text
    event = next(
        e for e in log(eng.client_admin, eng.client) if e["action"] == "organization.update"
    )
    assert event["actor_kind"] == "platform_admin"
    assert event["actor_name"] is event["actor_email"] is event["ip_address"] is None
    assert "Platformescu" not in str(event) and root.user.email not in str(event)
    # Searching by them tells nothing either, not even that there is something.
    assert log(eng.client_admin, eng.client, person_id=str(root.user.id)) == []
    people = eng.client_admin.get(f"/organizations/{eng.client.id}/audit-events/filters").json()
    assert str(root.user.id) not in str(people)
    # Later no longer one: what they did then is still shown the same way.
    db.get(User, root.user.id).is_platform_admin = False  # type: ignore[union-attr]
    db.flush()
    event = next(
        e for e in log(eng.client_admin, eng.client) if e["action"] == "organization.update"
    )
    assert event["actor_kind"] == "platform_admin" and event["actor_name"] is None


def test_somebody_unrelated_who_tried_is_not_named(
    eng: Engagement,  # noqa: F811
    db: Session,
    make_user: Any,
    make_org: Any,
) -> None:
    stranger = make_user(make_org(name="Unrelated"), Role.CLIENT_ADMIN)
    record_event(
        db,
        action="authz.denied",
        outcome="denied",
        ctx=FROM_HOME,
        actor_user_id=stranger.id,
        actor_email=stranger.email,
        organization_id=eng.client.id,
        details={"permission": "org:read"},
    )
    db.flush()
    event = next(e for e in log(eng.client_admin, eng.client) if e["action"] == "authz.denied")
    assert event["actor_kind"] == "other"
    assert event["actor_name"] is event["actor_email"] is event["actor_organization"] is None
    assert event["ip_address"] is None


def test_earlier_events_of_the_firm_are_found_through_the_audit(
    eng: Engagement,  # noqa: F811
    db: Session,
    earlier: Any,
) -> None:
    aid = create_audit(eng)["id"]
    who = {
        "actor_user_id": eng.auditor.user.id,
        "actor_email": eng.auditor.user.email,
        "organization_id": eng.provider.id,
        "ip_address": "198.51.100.4",
    }
    named = earlier("request.download", details={"audit_id": aid}, **who)
    unnamed = earlier("report.download", details={"format": "pdf"}, **who)
    team = earlier("task.create", details={"audit_id": aid}, **who)
    # Which conversation it was, or whether the vulnerability was confirmed, is not known.
    unsure = [
        earlier(a, details={"audit_id": aid}, **who)
        for a in ("conversation.download", "vuln.document_download")
    ]
    events = {e["id"]: e for e in log(eng.client_admin, eng.client)}
    assert named.id in events and events[named.id]["ip_address"] is None
    assert not {unnamed.id, team.id, *(e.id for e in unsure)} & set(events)
    since = eng.client_admin.get(f"/organizations/{eng.client.id}/audit-events/filters").json()
    assert since["complete_since"]
    # An event is never given twice, wherever it was found.
    ids = [e["id"] for e in log(eng.client_admin, eng.client)]
    assert len(ids) == len(set(ids)) and ids == sorted(ids, reverse=True)


# --------------------------------------------------------------------------- searching


def test_pages_and_filters(eng: Engagement, worked: dict[str, Any], db: Session) -> None:  # noqa: F811
    everything = log(eng.client_admin, eng.client)
    assert len(everything) > 10
    paged: list[dict[str, Any]] = []
    while True:
        more = log(
            eng.client_admin,
            eng.client,
            limit=3,
            **({"before_id": paged[-1]["id"]} if paged else {}),
        )
        if not more:
            break
        paged += more
    # Reading the log is not itself an event, so nothing came in between.
    assert paged == everything

    def only(**f: Any) -> list[dict[str, Any]]:
        return log(eng.client_admin, eng.client, **f)

    def expected(test: Any) -> list[int]:
        return [e["id"] for e in everything if test(e)]

    def ids(events: list[dict[str, Any]]) -> list[int]:
        return [e["id"] for e in events]

    assert ids(only(category="files")) == expected(lambda e: e["category"] == "files") != []
    assert (
        ids(only(audit_id=worked["id"])) == expected(lambda e: e["audit_id"] == worked["id"]) != []
    )
    assert only(audit_id=str(uuid.uuid4())) == []
    assert ids(only(outcome="failure")) == expected(lambda e: e["outcome"] == "failure")
    auditor = str(eng.auditor.user.id)
    assert "request.download" in actions(only(person_id=auditor))
    assert "team.add" in actions(only(person_id=auditor))  # done to them
    assert "request.upload" not in actions(only(person_id=auditor))
    now = utcnow()
    assert ids(only(since=(now - timedelta(hours=1)).isoformat())) == ids(everything)
    assert only(since=(now + timedelta(hours=1)).isoformat()) == []
    assert only(until=(now - timedelta(hours=1)).isoformat()) == []
    middle = everything[len(everything) // 2]["occurred_at"]
    assert ids(only(since=middle)) + ids(only(until=middle)) == ids(everything)
    r = eng.client_admin.get(
        f"/organizations/{eng.client.id}/audit-events",
        params={"since": now.isoformat(), "until": (now - timedelta(1)).isoformat()},
    )
    assert r.status_code == 422 and r.json()["error"]["code"] == "security_log.period"

    choices = eng.client_admin.get(f"/organizations/{eng.client.id}/audit-events/filters").json()
    assert {
        "id": auditor,
        "full_name": eng.auditor.user.full_name,
        "organization": "Audit Firm",
    } in (choices["people"])
    assert choices["audits"][0]["id"] == worked["id"]
    assert "platform" not in choices["categories"] and "files" in choices["categories"]


def test_the_dashboard_counts_what_the_log_shows(
    eng: Engagement,  # noqa: F811
    worked: dict[str, Any],
    db: Session,
) -> None:
    sign_in(db, eng.client_user.user, "failure")
    for who, org in ((eng.client_admin, eng.client), (eng.lead, eng.provider)):
        events = log(who, org)
        board = who.get(f"/organizations/{org.id}/dashboard").json()
        assert board["security_events_24h"] == len(events)
        assert board["failed_logins_24h"] == sum(
            e["action"] == "auth.login" and e["outcome"] == "failure" for e in events
        )


def test_words_in_the_readers_language(eng: Engagement, worked: dict[str, Any]) -> None:  # noqa: F811
    r = eng.client_admin.get(
        f"/organizations/{eng.client.id}/audit-events",
        params={"category": "files"},
        headers={"Accept-Language": "en"},
    )
    words = {e["action"]: e["what"] for e in r.json()}
    assert words["request.download"] == "File of a request downloaded"


# --------------------------------------------------------------------------- the platform


def test_the_platform_sees_administration_and_not_the_audits(
    eng: Engagement,  # noqa: F811
    worked: dict[str, Any],
    privileged: Any,  # noqa: F811
    db: Session,
) -> None:
    root = privileged(None, None, platform_admin=True)
    assert root.post(f"/admin/users/{eng.client_user.user.id}/deactivate").status_code == 200
    record_event(
        db, action="person.removed", outcome="success", target_type="user", details={"code": "P-1"}
    )
    db.flush()
    r = root.get("/admin/audit-events", params={"limit": 200})
    assert r.status_code == 200, r.text
    events = r.json()
    assert {"admin.user_deactivate", "person.removed"} <= set(actions(events))
    assert not {"request.download", "scope.approve", "auth.login"} & set(actions(events))
    done = next(e for e in events if e["action"] == "admin.user_deactivate")
    assert done["actor_email"] == root.user.email and done["actor_kind"] == "platform_admin"
    # The client is told of what was done to its member, and of the removal of nobody.
    ours = actions(log(eng.client_admin, eng.client))
    assert "admin.user_deactivate" in ours and "person.removed" not in ours
    for who in (eng.client_admin, eng.lead):
        assert who.get("/admin/audit-events").status_code == 403
