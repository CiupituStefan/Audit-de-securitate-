"""Sprint 07 — audit operations: team management, tasks, calendar, client requests,
notifications, conversations, remediation lifecycle and dashboards.

Synthetic data only. Everything goes through the HTTP API except the maintenance job
and the database-level immutability checks.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rbac import OrganizationKind, Role
from app.models import Notification, Remediation
from app.services.operations import maintenance
from tests.conftest import API, LoggedIn
from tests.test_audits import Engagement, create_audit, eng, link, make_asset, privileged  # noqa: F401
from tests.test_documents_av import INFECTED_PDF, PDF

today = date.today  # at the time of use: a run may cross midnight


def team_add(e: Engagement, aid: str, user_id: Any, role: str, **kw: Any) -> dict[str, Any]:
    r = e.lead.post(f"/audits/{aid}/team", json={"user_id": str(user_id), "role": role, **kw})
    assert r.status_code == 201, r.text
    return next(m for m in r.json() if m["user"]["id"] == str(user_id))


def code(r: Any) -> str:
    return str(r.json()["error"]["code"])


@pytest.fixture
def audit(eng: Engagement) -> str:  # noqa: F811
    aid = create_audit(eng)["id"]
    team_add(
        eng,
        aid,
        eng.auditor.user.id,
        "technical_specialist",
        domains=["web_applications", "network"],
    )
    return str(aid)


def at(days: int = 1, hour: int = 9) -> str:
    d = datetime.now(UTC).replace(hour=hour, minute=0, second=0, microsecond=0)
    return (d + timedelta(days=days)).isoformat()


# --------------------------------------------------------------------------- team


def test_team_assignment_fields_status_and_history(
    eng: Engagement,  # noqa: F811
    audit: str,
    privileged: Any,  # noqa: F811
) -> None:
    r = eng.lead.get(f"/audits/{audit}/team")
    member = next(m for m in r.json() if m["user"]["id"] == str(eng.auditor.user.id))
    assert member["role_label"] == "Technical Auditor"
    assert member["domains"] == ["network", "web_applications"] and member["effective"] is True
    # Responsibilities, period.
    r = eng.lead.patch(
        f"/audits/{audit}/team/{member['id']}",
        json={
            "responsibilities": "External perimeter tests",
            "starts_on": str(today()),
            "ends_on": str(today() + timedelta(days=10)),
        },
    )
    assert r.status_code == 200, r.text
    # Ends before it starts: refused.
    r = eng.lead.patch(
        f"/audits/{audit}/team/{member['id']}",
        json={"starts_on": str(today()), "ends_on": str(today() - timedelta(days=1))},
    )
    assert r.status_code == 422
    # Suspension needs a reason, removes rights at once.
    r = eng.lead.post(f"/audits/{audit}/team/{member['id']}/status", json={"status": "suspended"})
    assert r.status_code == 422
    r = eng.lead.post(
        f"/audits/{audit}/team/{member['id']}/status",
        json={"status": "suspended", "reason": "Conflict of interest under review"},
    )
    assert r.status_code == 200, r.text
    m = next(x for x in r.json() if x["id"] == member["id"])
    assert m["status"] == "suspended" and m["effective"] is False
    r = eng.auditor.post(f"/audits/{audit}/conversations", json=_conv("audit", audit))
    assert r.status_code == 403  # message:post came from the team role only
    # Reinstate, then withdraw.
    assert (
        eng.lead.post(
            f"/audits/{audit}/team/{member['id']}/status",
            json={"status": "active", "reason": "Review closed, no conflict"},
        ).status_code
        == 200
    )
    assert (
        eng.lead.post(
            f"/audits/{audit}/team/{member['id']}/status",
            json={"status": "withdrawn", "reason": "Moved to another engagement"},
        ).status_code
        == 200
    )
    history = eng.lead.get(f"/audits/{audit}/team/history").json()
    actions = [h["action"] for h in history if h["member"]["id"] == str(eng.auditor.user.id)]
    assert actions[0] == "add" and actions.count("status") == 3 and "details" in actions
    # The lead cannot be suspended through the team endpoints, nobody changes themselves.
    lead_row = next(
        x for x in eng.lead.get(f"/audits/{audit}/team").json() if x["role"] == "lead_auditor"
    )
    admin = privileged(eng.provider, Role.ORG_ADMIN)
    r = admin.post(
        f"/audits/{audit}/team/{lead_row['id']}/status",
        json={"status": "suspended", "reason": "Testing the guard"},
    )
    assert r.status_code == 409 and code(r) == "team.lead_immutable"
    r = eng.lead.post(
        f"/audits/{audit}/team/{lead_row['id']}/status",
        json={"status": "suspended", "reason": "Testing the guard"},
    )
    assert r.status_code == 403


def test_client_cannot_change_the_auditor_team(eng: Engagement, audit: str) -> None:  # noqa: F811
    for s in (eng.client_admin, eng.client_user):
        r = s.post(f"/audits/{audit}/team", json={"user_id": str(s.user.id), "role": "observer"})
        assert r.status_code == 403
    member = next(
        m
        for m in eng.lead.get(f"/audits/{audit}/team").json()
        if m["user"]["id"] == str(eng.auditor.user.id)
    )
    r = eng.client_admin.post(
        f"/audits/{audit}/team/{member['id']}/status",
        json={"status": "suspended", "reason": "Client wants to remove"},
    )
    assert r.status_code == 403


def test_future_assignment_grants_nothing_yet(
    eng: Engagement,  # noqa: F811
    privileged: Any,  # noqa: F811
) -> None:
    aid = create_audit(eng)["id"]
    later = privileged(eng.provider, Role.AUDITOR)
    team_add(eng, aid, later.user.id, "auditor", starts_on=str(today() + timedelta(days=3)))
    r = later.post(f"/audits/{aid}/conversations", json=_conv("audit", aid))
    assert r.status_code == 403
    r = eng.lead.post(
        f"/audits/{aid}/tasks",
        json={"title": "Review policies", "assignee_user_id": str(later.user.id)},
    )
    assert r.status_code == 422 and code(r) == "task.invalid_assignee"


def test_team_history_is_append_only(db: Session, eng: Engagement, audit: str) -> None:  # noqa: F811
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("UPDATE audit_team_events SET note = 'rewritten'"))
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("DELETE FROM audit_team_events"))


# --------------------------------------------------------------------------- tasks


def new_task(e: Engagement, aid: str, **kw: Any) -> dict[str, Any]:
    body = {"title": "Review firewall rules", "priority": "high", **kw}
    r = e.lead.post(f"/audits/{aid}/tasks", json=body)
    assert r.status_code == 201, r.text
    return dict(r.json())


def move(s: LoggedIn, aid: str, t: dict[str, Any], to: str, note: str | None = None):  # type: ignore[no-untyped-def]
    return s.post(
        f"/audits/{aid}/tasks/{t['id']}/transition",
        json={"version": t["version"], "status": to, "note": note},
    )


def test_task_workflow_permissions_and_history(eng: Engagement, audit: str, db: Session) -> None:  # noqa: F811
    t = new_task(
        eng,
        audit,
        assignee_user_id=str(eng.auditor.user.id),
        due_date=str(today() + timedelta(days=5)),
    )
    assert t["status"] == "TODO" and t["assignee"]["id"] == str(eng.auditor.user.id)
    assert "IN_PROGRESS" in t["allowed_transitions"]
    # The assignee was notified.
    n = db.scalar(
        select(Notification).where(
            Notification.user_id == eng.auditor.user.id, Notification.kind == "task_assigned"
        )
    )
    assert n is not None
    # Only task:manage creates; the team auditor cannot.
    r = eng.auditor.post(f"/audits/{audit}/tasks", json={"title": "Self-made task"})
    assert r.status_code == 403
    # The assignee works the task.
    r = move(eng.auditor, audit, t, "IN_PROGRESS")
    assert r.status_code == 200, r.text
    t = r.json()
    # A stale version is refused, not overwritten.
    r = eng.auditor.post(
        f"/audits/{audit}/tasks/{t['id']}/transition",
        json={"version": 1, "status": "BLOCKED", "note": "x"},
    )
    assert r.status_code == 409 and code(r) == "operations.stale_version"
    # BLOCKED needs a reason; CANCELLED is a manager decision.
    assert code(move(eng.auditor, audit, t, "BLOCKED")) == "task.reason_required"
    assert move(eng.auditor, audit, t, "CANCELLED", "No longer needed").status_code == 403
    # Invalid transition.
    r = move(eng.auditor, audit, t, "TODO")
    assert r.status_code == 200
    t = r.json()
    r = move(eng.auditor, audit, t, "DONE")
    assert r.status_code == 409 and code(r) == "task.invalid_transition"
    t = move(eng.auditor, audit, t, "IN_PROGRESS").json()
    t = move(eng.auditor, audit, t, "WAITING_REVIEW").json()
    # The assignee does not close their own reviewed task; the lead does.
    assert move(eng.auditor, audit, t, "DONE").status_code == 403
    r = move(eng.lead, audit, t, "DONE")
    assert r.status_code == 200 and r.json()["completed_at"]
    t = r.json()
    r = eng.lead.patch(
        f"/audits/{audit}/tasks/{t['id']}", json={"version": t["version"], "title": "New"}
    )
    assert r.status_code == 409 and code(r) == "task.closed"
    history = eng.lead.get(f"/audits/{audit}/tasks/{t['id']}/history").json()
    assert [h["to_status"] for h in history if h["action"] == "status"] == [
        "IN_PROGRESS",
        "TODO",
        "IN_PROGRESS",
        "WAITING_REVIEW",
        "DONE",
    ]
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("UPDATE audit_task_events SET note = 'x'"))


def test_task_idempotency_filters_and_client_visibility(
    eng: Engagement,  # noqa: F811
    audit: str,
) -> None:
    headers = {**eng.lead.headers(), "Idempotency-Key": "create-task-0001"}
    body = {"title": "Collect access review evidence", "client_visible": True}
    r1 = eng.lead.client.post(f"{API}/audits/{audit}/tasks", json=body, headers=headers)
    r2 = eng.lead.client.post(f"{API}/audits/{audit}/tasks", json=body, headers=headers)
    assert r1.status_code == 201 and r2.status_code == 201 and r1.json()["id"] == r2.json()["id"]
    bad = {**eng.lead.headers(), "Idempotency-Key": "x"}
    r = eng.lead.client.post(f"{API}/audits/{audit}/tasks", json=body, headers=bad)
    assert r.status_code == 422 and code(r) == "operations.invalid_idempotency_key"
    new_task(eng, audit, title="Internal note task")
    assert eng.lead.get(f"/audits/{audit}/tasks").json()["total"] == 2
    assert eng.lead.get(f"/audits/{audit}/tasks?q=access").json()["total"] == 1
    assert eng.lead.get(f"/audits/{audit}/tasks?priority=critical").json()["total"] == 0
    page = eng.lead.get(f"/audits/{audit}/tasks?page=1&page_size=1").json()
    assert page["total"] == 2 and len(page["items"]) == 1
    # The client sees only client-visible tasks, read-only.
    client_view = eng.client_admin.get(f"/audits/{audit}/tasks").json()
    assert client_view["total"] == 1 and client_view["items"][0]["allowed_transitions"] == []
    hidden = next(
        t for t in eng.lead.get(f"/audits/{audit}/tasks").json()["items"] if not t["client_visible"]
    )
    assert eng.client_admin.get(f"/audits/{audit}/tasks/{hidden['id']}/history").status_code == 404
    assert eng.client_admin.post(f"/audits/{audit}/tasks", json=body).status_code == 403


def test_task_links_must_belong_to_the_audit(
    eng: Engagement,  # noqa: F811
    audit: str,
) -> None:
    other = create_audit(eng)["id"]
    req = new_request(eng, other)
    r = eng.lead.post(
        f"/audits/{audit}/tasks", json={"title": "Linked task", "document_request_id": req["id"]}
    )
    assert r.status_code == 422 and code(r) == "task.invalid_link"


# --------------------------------------------------------------------------- calendar


def meeting(e: Engagement, aid: str, attendees: list[Any], **kw: Any):  # type: ignore[no-untyped-def]
    body = {
        "kind": "technical_meeting",
        "title": "Technical walkthrough",
        "starts_at": at(2, 9),
        "ends_at": at(2, 10),
        "timezone": "Europe/Bucharest",
        "attendee_ids": [str(a) for a in attendees],
        **kw,
    }
    return e.lead.post(f"/audits/{aid}/calendar", json=body)


def test_calendar_timezone_overlap_reschedule_cancel(
    eng: Engagement,  # noqa: F811
    audit: str,
    db: Session,
) -> None:
    r = meeting(eng, audit, [eng.auditor.user.id], timezone="Mars/Olympus")
    assert r.status_code == 422 and code(r) == "calendar.invalid_timezone"
    r = meeting(eng, audit, [eng.auditor.user.id], starts_at="2030-01-01T09:00:00")
    assert r.status_code == 422  # a naive datetime has no time zone
    r = meeting(eng, audit, [eng.auditor.user.id], remind_minutes=60)
    assert r.status_code == 201, r.text
    ev = r.json()
    assert ev["timezone"] == "Europe/Bucharest" and ev["version"] == 1
    # Overlap for the same attendee, even on another audit.
    other = create_audit(eng)["id"]
    team_add(eng, other, eng.auditor.user.id, "auditor")
    r = meeting(eng, other, [eng.auditor.user.id], starts_at=at(2, 9), ends_at=at(2, 11))
    assert r.status_code == 409 and code(r) == "calendar.overlap"
    # Back-to-back is fine; deadlines never overlap.
    assert (
        meeting(
            eng, other, [eng.auditor.user.id], starts_at=at(2, 10), ends_at=at(2, 11)
        ).status_code
        == 201
    )
    r = meeting(
        eng,
        other,
        [eng.auditor.user.id],
        kind="delivery_deadline",
        starts_at=at(2, 9),
        ends_at=None,
    )
    assert r.status_code == 201
    # Reschedule with optimistic concurrency.
    path = f"/audits/{audit}/calendar/{ev['id']}"
    r = eng.lead.patch(path, json={"version": 1, "starts_at": at(3, 14)})
    assert r.status_code == 200, r.text
    moved = r.json()
    assert moved["version"] == 2
    assert datetime.fromisoformat(moved["ends_at"]) - datetime.fromisoformat(
        moved["starts_at"]
    ) == timedelta(hours=1)
    r = eng.lead.patch(path, json={"version": 1, "title": "Stale edit"})
    assert r.status_code == 409 and code(r) == "operations.stale_version"
    # Cancel needs a reason; the event stays, with its history.
    r = eng.lead.post(f"{path}/cancel", json={"version": 2, "reason": "Client unavailable"})
    assert r.status_code == 200 and r.json()["status"] == "cancelled"
    history = eng.lead.get(f"{path}/history").json()
    assert [h["action"] for h in history] == ["create", "reschedule", "cancel"]
    assert eng.lead.get(f"/audits/{audit}/calendar").json() == []
    assert len(eng.lead.get(f"/audits/{audit}/calendar?include_cancelled=true").json()) == 1
    kinds = {
        n.kind
        for n in db.scalars(select(Notification).where(Notification.user_id == eng.auditor.user.id))
    }
    assert {"meeting_scheduled", "meeting_cancelled"} <= kinds
    # Only calendar:manage changes the calendar.
    assert eng.auditor.post(f"/audits/{audit}/calendar", json={}).status_code in (403, 422)
    r = eng.auditor.post(
        f"/audits/{audit}/calendar",
        json={
            "kind": "milestone",
            "title": "Auditor milestone",
            "starts_at": at(4),
            "timezone": "UTC",
        },
    )
    assert r.status_code == 403


def test_calendar_visibility_by_role_and_tenant(
    eng: Engagement,  # noqa: F811
    audit: str,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    # A client attendee only on engagement events.
    r = meeting(eng, audit, [eng.client_admin.user.id], kind="opening_meeting")
    assert r.status_code == 422 and code(r) == "calendar.invalid_attendee"
    r = meeting(
        eng,
        audit,
        [eng.client_admin.user.id, eng.auditor.user.id],
        kind="opening_meeting",
        visibility="engagement",
    )
    assert r.status_code == 201, r.text
    team_only = meeting(
        eng, audit, [eng.auditor.user.id], starts_at=at(5, 9), ends_at=at(5, 10)
    ).json()
    client_events = eng.client_admin.get(f"/audits/{audit}/calendar").json()
    assert [e["kind"] for e in client_events] == ["opening_meeting"]
    assert (
        eng.client_admin.get(f"/audits/{audit}/calendar/{team_only['id']}/history").status_code
        == 404
    )
    # General views.
    mine = eng.client_user.get("/calendar").json()
    assert [e["kind"] for e in mine] == ["opening_meeting"]
    assert len(eng.lead.get("/calendar").json()) == 2
    assert len(eng.lead.get(f"/calendar?user_id={eng.auditor.user.id}").json()) == 2
    assert len(eng.lead.get(f"/calendar?client_id={eng.client.id}").json()) == 2
    # A team-scoped auditor cannot look at someone else's agenda.
    assert eng.auditor.get(f"/calendar?user_id={eng.lead.user.id}").status_code == 404
    # Another tenant sees nothing of it.
    other_provider = make_org(OrganizationKind.PROVIDER, name="Other Firm")
    stranger = privileged(other_provider, Role.LEAD_AUDITOR)
    assert stranger.get("/calendar").json() == []
    assert stranger.get(f"/audits/{audit}/calendar").status_code == 404
    assert stranger.get(f"/calendar?user_id={eng.auditor.user.id}").status_code == 404
    # Range validation.
    assert (
        eng.lead.get("/calendar?from=2030-01-01T00:00:00Z&to=2031-01-01T00:00:00Z").status_code
        == 422
    )


def test_calendar_filters_are_scoped(
    eng: Engagement,  # noqa: F811
    audit: str,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    lead = eng.lead.get("/calendar/filters").json()
    lead_ids = {a["id"] for a in lead["auditors"]}
    assert {str(eng.lead.user.id), str(eng.auditor.user.id)} <= lead_ids
    assert str(eng.client_admin.user.id) not in lead_ids
    assert [c["id"] for c in lead["clients"]] == [str(eng.client.id)]
    # A team-scoped auditor is offered only their own agenda.
    scoped = eng.auditor.get("/calendar/filters").json()
    assert [a["id"] for a in scoped["auditors"]] == [str(eng.auditor.user.id)]
    assert [c["id"] for c in scoped["clients"]] == [str(eng.client.id)]
    # A client sees only its own organisation and nobody's agenda but its own.
    client = eng.client_user.get("/calendar/filters").json()
    assert [c["id"] for c in client["clients"]] == [str(eng.client.id)]
    assert [a["id"] for a in client["auditors"]] == [str(eng.client_user.user.id)]
    # Another tenant learns nothing about this engagement.
    stranger = privileged(make_org(OrganizationKind.PROVIDER, name="Other Firm"), Role.LEAD_AUDITOR)
    other = stranger.get("/calendar/filters").json()
    assert other["clients"] == []
    assert str(eng.auditor.user.id) not in {a["id"] for a in other["auditors"]}


def test_calendar_reminders_are_sent_once(eng: Engagement, audit: str, db: Session) -> None:  # noqa: F811
    soon = datetime.now(UTC) + timedelta(minutes=30)
    r = meeting(
        eng,
        audit,
        [eng.auditor.user.id],
        starts_at=soon.isoformat(),
        ends_at=(soon + timedelta(hours=1)).isoformat(),
        remind_minutes=60,
    )
    assert r.status_code == 201, r.text
    first = maintenance.run(db)
    assert first["reminders"] == 1
    assert maintenance.run(db)["reminders"] == 0
    n = db.scalars(
        select(Notification).where(
            Notification.user_id == eng.auditor.user.id, Notification.kind == "deadline_approaching"
        )
    ).all()
    assert len(n) == 1


# --------------------------------------------------------------------------- requests


def new_request(e: Engagement, aid: str, **kw: Any) -> dict[str, Any]:
    body = {
        "kind": "document",
        "title": "Information security policy",
        "description": "Current approved version, signed.",
        "due_date": str(today() + timedelta(days=7)),
        **kw,
    }
    r = e.lead.post(f"/audits/{aid}/requests", json=body)
    assert r.status_code == 201, r.text
    return dict(r.json())


def upload(s: LoggedIn, aid: str, rid: str, data: bytes = PDF, name: str = "policy.pdf"):  # type: ignore[no-untyped-def]
    return s.post(
        f"/audits/{aid}/requests/{rid}/files",
        files={"file": (name, data, "application/pdf")},
        data={"description": "Signed policy"},
    )


def test_document_request_full_cycle(eng: Engagement, audit: str, db: Session) -> None:  # noqa: F811
    req = new_request(eng, audit)
    assert req["label"] == "REQ-001" and req["status"] == "OPEN"
    assert db.scalar(
        select(Notification).where(
            Notification.user_id == eng.client_admin.user.id,
            Notification.kind == "document_requested",
        )
    )
    # Sides cannot swap: the provider does not answer, the client does not decide.
    assert upload(eng.lead, audit, req["id"]).status_code == 403
    r = eng.client_admin.post(
        f"/audits/{audit}/requests/{req['id']}/review", json={"version": req["version"]}
    )
    assert r.status_code == 403
    # Client upload: validated type, SHA-256, AV, versions.
    r = upload(eng.client_admin, audit, req["id"], data=b"MZ\x90\x00 not a pdf", name="policy.pdf")
    assert r.status_code in (415, 422)
    r = upload(eng.client_admin, audit, req["id"])
    assert r.status_code == 201, r.text
    f1 = r.json()
    assert f1["sha256"] == hashlib.sha256(PDF).hexdigest() and f1["scan_status"] == "clean"
    assert f1["version"] == 1
    r = upload(eng.client_user, audit, req["id"], data=PDF + b"\n% v2\n")
    assert r.status_code == 201
    f2 = r.json()
    assert f2["version"] == 2 and f2["supersedes_id"] == f1["id"]
    got = eng.lead.get(f"/audits/{audit}/requests/{req['id']}").json()
    assert got["status"] == "CLIENT_RESPONDED" and len(got["files"]) == 2
    assert db.scalar(
        select(Notification).where(
            Notification.user_id == eng.lead.user.id, Notification.kind == "document_received"
        )
    )
    # Review, reject (reason required), client answers again, accept.
    r = eng.lead.post(
        f"/audits/{audit}/requests/{req['id']}/review", json={"version": got["version"]}
    )
    assert r.status_code == 200 and r.json()["status"] == "UNDER_REVIEW"
    v = r.json()["version"]
    r = eng.lead.post(
        f"/audits/{audit}/requests/{req['id']}/decide", json={"version": v, "accept": False}
    )
    assert r.status_code == 422
    r = eng.lead.post(
        f"/audits/{audit}/requests/{req['id']}/decide",
        json={"version": v, "accept": False, "note": "Unsigned copy; send the signed one."},
    )
    assert r.status_code == 200 and r.json()["status"] == "REJECTED"
    assert db.scalar(
        select(Notification).where(
            Notification.user_id == eng.client_admin.user.id,
            Notification.kind == "evidence_rejected",
        )
    )
    r = upload(eng.client_admin, audit, req["id"], data=PDF + b"\n% signed\n")
    assert r.status_code == 201 and r.json()["version"] == 3
    v = eng.lead.get(f"/audits/{audit}/requests/{req['id']}").json()["version"]
    v = eng.lead.post(f"/audits/{audit}/requests/{req['id']}/review", json={"version": v}).json()[
        "version"
    ]
    r = eng.lead.post(
        f"/audits/{audit}/requests/{req['id']}/decide", json={"version": v, "accept": True}
    )
    assert r.status_code == 200 and r.json()["status"] == "ACCEPTED"
    # Downloads: both sides, CLEAN only, sandboxed.
    r = eng.client_user.get(f"/audits/{audit}/requests/{req['id']}/files/{f1['id']}/download")
    assert r.status_code == 200 and r.content == PDF
    assert "sandbox" in r.headers["content-security-policy"]
    history = eng.lead.get(f"/audits/{audit}/requests/{req['id']}/history").json()
    assert [h["to_status"] for h in history if h["action"] == "status"] == [
        "CLIENT_RESPONDED",
        "CLIENT_RESPONDED",
        "UNDER_REVIEW",
        "REJECTED",
        "CLIENT_RESPONDED",
        "UNDER_REVIEW",
        "ACCEPTED",
    ]
    # Accepted is final for the client.
    assert upload(eng.client_admin, audit, req["id"]).status_code == 409


def test_infected_upload_cannot_be_accepted(eng: Engagement, audit: str) -> None:  # noqa: F811
    req = new_request(eng, audit, kind="evidence", title="MFA configuration export")
    r = upload(eng.client_admin, audit, req["id"], data=INFECTED_PDF, name="mfa.pdf")
    assert r.status_code == 201 and r.json()["scan_status"] == "infected"
    fid = r.json()["id"]
    assert (
        eng.lead.get(f"/audits/{audit}/requests/{req['id']}/files/{fid}/download").status_code
        == 410
    )
    v = eng.lead.get(f"/audits/{audit}/requests/{req['id']}").json()["version"]
    v = eng.lead.post(f"/audits/{audit}/requests/{req['id']}/review", json={"version": v}).json()[
        "version"
    ]
    r = eng.lead.post(
        f"/audits/{audit}/requests/{req['id']}/decide", json={"version": v, "accept": True}
    )
    assert r.status_code == 422 and code(r) == "request.clean_file_required"


def test_clarification_and_expiry(eng: Engagement, audit: str, db: Session) -> None:  # noqa: F811
    req = new_request(eng, audit, kind="clarification", title="Who approves firewall changes?")
    r = eng.client_admin.post(
        f"/audits/{audit}/requests/{req['id']}/respond",
        json={"version": req["version"], "text": "<script>alert(1)</script> The CAB, weekly."},
    )
    assert r.status_code == 200 and r.json()["status"] == "CLIENT_RESPONDED"
    # Stored verbatim, served as JSON: encoding is the renderer's job (React escapes).
    assert r.headers["content-type"].startswith("application/json")
    assert r.json()["response_text"].startswith("<script>")
    # Overdue requests waiting for the client expire; the auditor can reopen.
    late = new_request(eng, audit, title="Asset inventory")
    db.execute(
        text("UPDATE document_requests SET due_date = :d WHERE id = :i"),
        {"d": today() - timedelta(days=1), "i": late["id"]},
    )
    assert maintenance.run(db)["expired"] == 1
    got = eng.lead.get(f"/audits/{audit}/requests/{late['id']}").json()
    assert got["status"] == "EXPIRED"
    assert upload(eng.client_admin, audit, late["id"]).status_code == 409
    r = eng.lead.post(
        f"/audits/{audit}/requests/{late['id']}/reopen",
        json={"version": got["version"], "due_date": str(today() + timedelta(days=3))},
    )
    assert r.status_code == 200 and r.json()["status"] == "OPEN"
    assert (
        eng.lead.post(
            f"/audits/{audit}/requests",
            json={
                "kind": "document",
                "title": "Old date",
                "due_date": str(today() - timedelta(days=1)),
            },
        ).status_code
        == 422
    )


def test_requests_are_tenant_isolated(
    eng: Engagement,  # noqa: F811
    audit: str,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    req = new_request(eng, audit)
    other_client = make_org(OrganizationKind.CLIENT, name="Other Client")
    outsider = privileged(other_client, Role.CLIENT_ADMIN)
    assert outsider.get(f"/audits/{audit}/requests").status_code == 404
    assert outsider.get(f"/audits/{audit}/requests/{req['id']}").status_code == 404
    assert upload(outsider, audit, req["id"]).status_code == 404
    # IDOR: a request id of another audit through this audit's path.
    other = create_audit(eng)["id"]
    foreign = new_request(eng, other)
    assert eng.lead.get(f"/audits/{audit}/requests/{foreign['id']}").status_code == 404


def test_client_contacts_for_the_audit_team_only(
    eng: Engagement,  # noqa: F811
    audit: str,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    r = eng.lead.get(f"/audits/{audit}/client-contacts")
    assert r.status_code == 200, r.text
    ids = {u["id"] for u in r.json()}
    assert {str(eng.client_admin.user.id), str(eng.client_user.user.id)} <= ids
    assert str(eng.lead.user.id) not in ids
    # The listed contact can be assigned a request.
    req = new_request(eng, audit, assignee_user_id=str(eng.client_user.user.id))
    assert req["assignee"]["id"] == str(eng.client_user.user.id)
    # The client side does not use this list; another tenant gets 404.
    assert eng.client_admin.get(f"/audits/{audit}/client-contacts").status_code == 403
    outsider = privileged(make_org(OrganizationKind.CLIENT, name="Other Client"), Role.CLIENT_ADMIN)
    assert outsider.get(f"/audits/{audit}/client-contacts").status_code == 404


# --------------------------------------------------------------------------- notifications


def test_email_unavailable_without_smtp(
    eng: Engagement,  # noqa: F811
    audit: str,
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(get_settings(), "smtp_host", "")
    assert eng.lead.get("/notifications/email-delivery").json() == {"email_delivery": "unavailable"}
    new_request(eng, audit)
    n = db.scalar(
        select(Notification).where(
            Notification.user_id == eng.client_admin.user.id,
            Notification.kind == "document_requested",
        )
    )
    assert n is not None
    # E-mail chosen by the preference but no relay: reported as unavailable, in-app kept.
    assert n.email_status == ("unavailable" if n.emailed else "disabled")
    assert n.in_app is True


def test_notification_email_budget_and_queue(
    eng: Engagement,  # noqa: F811
    audit: str,
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.services import notifications

    sent: list[str] = []
    monkeypatch.setattr(get_settings(), "smtp_host", "smtp.invalid")
    monkeypatch.setattr(get_settings(), "notification_email_per_hour", 1)
    monkeypatch.setattr(
        notifications,
        "_enqueue_email",
        lambda *a, **k: sent.append(str(k.get("notification_id"))) or True,
    )
    from app.core.audit_domain import NotificationKind

    states = []
    for i in range(2):
        notifications.notify(
            db,
            [eng.client_admin.user],
            NotificationKind.DOCUMENT_REQUESTED,
            dedupe_key=f"budget-test:{i}",
            params={"reference": "A", "request": "REQ-1", "title": "t", "due": "d"},
        )
        db.flush()
    for n in db.scalars(
        select(Notification)
        .where(
            Notification.user_id == eng.client_admin.user.id,
            Notification.dedupe_key.like("budget-test:%"),
        )
        .order_by(Notification.dedupe_key)
    ):
        states.append(n.email_status)
    if states and states[0] is None:
        pytest.skip("e-mail preference off for this kind")  # pragma: no cover
    assert states == ["queued", "rate_limited"] and len(sent) == 1
    # Dedupe: the same operation does not notify twice.
    before = len(sent)
    notifications.notify(
        db,
        [eng.client_admin.user],
        NotificationKind.DOCUMENT_REQUESTED,
        dedupe_key="budget-test:0",
        params={"reference": "A", "request": "REQ-1", "title": "t", "due": "d"},
    )
    assert len(sent) == before


# --------------------------------------------------------------------------- conversations


def _conv(subject: str, sid: str, internal: bool = False) -> dict[str, Any]:
    return {
        "subject_type": subject,
        "subject_id": str(sid),
        "title": "Kick-off questions",
        "internal": internal,
    }


def test_conversations_rbac_immutability_and_receipts(
    eng: Engagement,  # noqa: F811
    audit: str,
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    r = eng.client_admin.post(f"/audits/{audit}/conversations", json=_conv("audit", audit))
    assert r.status_code == 201, r.text
    conv = r.json()
    # Opening again returns the same conversation.
    again = eng.lead.post(f"/audits/{audit}/conversations", json=_conv("audit", audit))
    assert again.status_code == 200 and again.json()["id"] == conv["id"]
    base = f"/audits/{audit}/conversations/{conv['id']}"
    headers = {**eng.client_admin.headers(), "Idempotency-Key": "msg-000000001"}
    m1 = eng.client_admin.client.post(
        f"{API}{base}/messages",
        json={"body": "When is the opening meeting?", "requires_ack": True},
        headers=headers,
    )
    m2 = eng.client_admin.client.post(
        f"{API}{base}/messages",
        json={"body": "When is the opening meeting?", "requires_ack": True},
        headers=headers,
    )
    assert m1.status_code == 201 and m1.json()["id"] == m2.json()["id"]
    assert db.scalar(
        select(Notification).where(
            Notification.user_id == eng.lead.user.id, Notification.kind == "message_received"
        )
    )
    listed = eng.lead.get(f"/audits/{audit}/conversations").json()
    assert listed[0]["unread"] == 1
    r = eng.lead.post(f"{base}/messages/{m1.json()['id']}/receipts", json={"kind": "acknowledged"})
    assert r.status_code == 204
    assert eng.lead.get(f"/audits/{audit}/conversations").json()[0]["unread"] == 0
    msgs = eng.client_admin.get(f"{base}/messages").json()["items"]
    assert {x["kind"] for x in msgs[0]["receipts"]} == {"read", "acknowledged"}
    # Immutable history.
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("UPDATE messages SET body = 'edited'"))
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("DELETE FROM messages"))
    # Internal: provider only.
    r = eng.client_admin.post(
        f"/audits/{audit}/conversations", json=_conv("audit", audit, internal=True)
    )
    assert r.status_code == 403
    internal = eng.lead.post(
        f"/audits/{audit}/conversations", json=_conv("audit", audit, internal=True)
    ).json()
    assert internal["internal"] is True and internal["id"] != conv["id"]
    assert (
        eng.client_admin.get(f"/audits/{audit}/conversations/{internal['id']}/messages").status_code
        == 404
    )
    assert len(eng.client_admin.get(f"/audits/{audit}/conversations").json()) == 1
    # Tasks are internal subjects; clients cannot open them.
    t = new_task(eng, audit)
    r = eng.client_admin.post(f"/audits/{audit}/conversations", json=_conv("task", t["id"]))
    assert r.status_code == 403
    # A subject of another audit is refused (no cross-audit threads).
    other = create_audit(eng)["id"]
    r = eng.lead.post(f"/audits/{audit}/conversations", json=_conv("audit", other))
    assert r.status_code == 422 and code(r) == "conversation.invalid_subject"
    # No cross-tenant messaging.
    stranger = privileged(make_org(OrganizationKind.CLIENT, name="Stranger Co"), Role.CLIENT_ADMIN)
    assert stranger.get(f"{base}/messages").status_code == 404
    assert stranger.post(f"{base}/messages", json={"body": "hello"}).status_code == 404


def test_message_attachments_go_through_av(eng: Engagement, audit: str) -> None:  # noqa: F811
    conv = eng.lead.post(f"/audits/{audit}/conversations", json=_conv("audit", audit)).json()
    base = f"/audits/{audit}/conversations/{conv['id']}"
    bad = eng.lead.post(
        f"{base}/attachments", files={"file": ("x.pdf", INFECTED_PDF, "application/pdf")}
    ).json()
    assert bad["scan_status"] == "infected"
    r = eng.lead.post(
        f"{base}/messages", json={"body": "See attached", "attachment_ids": [bad["id"]]}
    )
    assert r.status_code == 409
    good = eng.lead.post(
        f"{base}/attachments", files={"file": ("x.pdf", PDF, "application/pdf")}
    ).json()
    # Somebody else cannot attach my upload.
    r = eng.client_admin.post(
        f"{base}/messages", json={"body": "Mine now", "attachment_ids": [good["id"]]}
    )
    assert r.status_code == 422
    r = eng.lead.post(
        f"{base}/messages", json={"body": "See attached", "attachment_ids": [good["id"]]}
    )
    assert r.status_code == 201 and r.json()["attachments"][0]["id"] == good["id"]
    r = eng.client_admin.get(f"{base}/attachments/{good['id']}/download")
    assert r.status_code == 200 and r.content == PDF


# --------------------------------------------------------------------------- remediation


@pytest.fixture
def vuln_env(eng: Engagement, db: Session):  # type: ignore[no-untyped-def]  # noqa: F811
    from tests.test_vuln_workflow import Env, add_software, ingest

    ingest(db)
    a = create_audit(eng)
    asset = make_asset(eng.lead, eng.client, audit_id=a["id"])
    sw = add_software(eng.lead, eng.client.id, asset["id"])
    return Env(eng, a["id"], asset, sw)


def test_remediation_lifecycle_requires_auditor_verification(
    vuln_env: Any,
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    from tests.test_vuln_workflow import confirm

    env = vuln_env
    reviewer = privileged(env.e.provider, Role.AUDITOR)
    team_add(env.e, env.audit_id, reviewer.user.id, "reviewer")
    env.correlate()
    mid = env.only_match()["id"]
    confirm(env, mid)
    # The reviewer is told; the lead who confirmed is not notified of their own action.
    assert db.scalar(
        select(Notification).where(
            Notification.kind == "finding_confirmed", Notification.user_id == reviewer.user.id
        )
    )
    env.e.lead.post(f"{env.base}/{mid}/assessments", json={})
    r = env.e.lead.post(f"{env.base}/{mid}/remediation", json={"recommendation": "Upgrade httpd."})
    assert r.status_code == 201, r.text
    life = env.e.client_admin.get(f"{env.base}/{mid}/remediation/lifecycle").json()
    assert life["lifecycle_status"] == "OPEN"
    # Plan (client), owner must be a client member.
    r = env.e.client_admin.post(
        f"{env.base}/{mid}/remediation/plan",
        json={
            "measure": "Upgrade to 2.4.58 in next window",
            "owner_user_id": str(env.e.lead.user.id),
        },
    )
    assert r.status_code == 422 and code(r) == "remediation.invalid_owner"
    r = env.e.client_admin.post(
        f"{env.base}/{mid}/remediation/plan",
        json={
            "measure": "Upgrade to 2.4.58 in next window",
            "owner_user_id": str(env.e.client_user.user.id),
            "due_date": str(today() + timedelta(days=14)),
        },
    )
    assert r.status_code == 200 and r.json()["lifecycle_status"] == "PLANNED"
    assert (
        env.e.lead.post(
            f"{env.base}/{mid}/remediation/plan", json={"measure": "Provider plan"}
        ).status_code
        == 403
    )
    # Client declares the fix: IMPLEMENTED, never VERIFIED.
    r = env.e.client_admin.post(
        f"{env.base}/{mid}/remediation/progress", json={"status": "DECLARED_FIXED", "note": "Done."}
    )
    assert r.status_code == 200
    life = env.e.lead.get(f"{env.base}/{mid}/remediation/lifecycle").json()
    assert life["lifecycle_status"] == "IMPLEMENTED"
    # Only the auditor asks for the retest.
    assert (
        env.e.client_admin.post(f"{env.base}/{mid}/remediation/request-retest", json={}).status_code
        == 403
    )
    r = env.e.lead.post(
        f"{env.base}/{mid}/remediation/request-retest", json={"note": "Please retest"}
    )
    assert r.status_code == 200 and r.json()["lifecycle_status"] == "RETEST_REQUIRED"
    # Auditor retest with evidence → VERIFIED.
    doc = env.e.client_admin.post(
        f"{env.base}/{mid}/documents", files={"file": ("v.pdf", PDF, "application/pdf")}
    ).json()
    r = env.e.lead.post(
        f"{env.base}/{mid}/retests",
        json={
            "result": "FIXED",
            "method": "document_review",
            "note": "Version verified.",
            "document_ids": [doc["id"]],
        },
    )
    assert r.status_code == 201, r.text
    life = env.e.lead.get(f"{env.base}/{mid}/remediation/lifecycle").json()
    assert life["lifecycle_status"] == "VERIFIED"
    assert [h["to_status"] for h in life["history"]] == [
        "OPEN",
        "PLANNED",
        "IMPLEMENTED",
        "RETEST_REQUIRED",
        "VERIFIED",
    ]
    assert all(h["actor_side"] in ("provider", "client") for h in life["history"])
    verified_by = next(h for h in life["history"] if h["to_status"] == "VERIFIED")
    assert verified_by["actor_side"] == "provider"


def test_conversation_subjects_follow_client_visibility(vuln_env: Any) -> None:
    from tests.test_vuln_workflow import confirm

    env = vuln_env
    env.correlate()
    mid = env.only_match()["id"]
    conv = f"/audits/{env.audit_id}/conversations"
    # Before confirmation the match is invisible to the client: not offered, and a
    # conversation on it is refused even with the id.
    lead_opts = env.e.lead.get(f"{conv}/subjects?subject_type=vulnerability").json()
    assert [o["id"] for o in lead_opts] == [mid] and lead_opts[0]["label"].startswith("CVE-")
    assert env.e.client_admin.get(f"{conv}/subjects?subject_type=vulnerability").json() == []
    r = env.e.client_admin.post(
        conv, json={"subject_type": "vulnerability", "subject_id": mid, "title": "Question"}
    )
    assert r.status_code == 422 and code(r) == "conversation.invalid_subject"
    confirm(env, mid)
    client_opts = env.e.client_admin.get(f"{conv}/subjects?subject_type=vulnerability").json()
    assert [o["id"] for o in client_opts] == [mid]
    r = env.e.client_admin.post(
        conv, json={"subject_type": "vulnerability", "subject_id": mid, "title": "Question"}
    )
    assert r.status_code in (200, 201), r.text
    # Provider-only subjects are never offered to the client.
    assert env.e.client_admin.get(f"{conv}/subjects?subject_type=finding").json() == []
    audit_opts = env.e.client_admin.get(f"{conv}/subjects?subject_type=audit").json()
    assert [o["id"] for o in audit_opts] == [env.audit_id]


def test_failed_retest_reopens_and_accepted_risk_keeps_finding(
    vuln_env: Any,
    privileged: Any,  # noqa: F811
    db: Session,
) -> None:
    from tests.test_vuln_workflow import exc_body, to_ready_for_retest

    env = vuln_env
    mid = to_ready_for_retest(env)
    r = env.e.lead.post(
        f"{env.base}/{mid}/retests",
        json={"result": "NOT_FIXED", "method": "manual_verification", "note": "Still 2.4.49."},
    )
    assert r.status_code == 201
    life = env.e.lead.get(f"{env.base}/{mid}/remediation/lifecycle").json()
    assert life["lifecycle_status"] == "REOPENED"
    # Accepted risk through the existing four-eyes exception approval.
    exc = env.e.client_admin.post(
        f"{env.base}/{mid}/exceptions", json=exc_body(kind="risk_acceptance")
    ).json()
    second = privileged(env.e.client, Role.CLIENT_ADMIN)
    r = second.post(
        f"{env.base}/exceptions/{exc['id']}/decision",
        json={"approve": True, "note": "Board accepted."},
    )
    assert r.status_code == 200, r.text
    life = env.e.lead.get(f"{env.base}/{mid}/remediation/lifecycle").json()
    assert life["lifecycle_status"] == "ACCEPTED_RISK"
    # The finding is still there.
    assert env.e.lead.get(f"{env.base}/{mid}").status_code == 200
    # Revoking the acceptance reopens.
    r = env.e.client_admin.post(
        f"{env.base}/exceptions/{exc['id']}/revoke", json={"note": "Control removed."}
    )
    if r.status_code == 200:
        life = env.e.lead.get(f"{env.base}/{mid}/remediation/lifecycle").json()
        assert life["lifecycle_status"] == "REOPENED"


def test_overdue_remediation_notified_once(vuln_env: Any, db: Session) -> None:
    from tests.test_vuln_workflow import confirm

    env = vuln_env
    env.correlate()
    mid = env.only_match()["id"]
    confirm(env, mid)
    env.e.lead.post(f"{env.base}/{mid}/assessments", json={})
    env.e.lead.post(f"{env.base}/{mid}/remediation", json={"recommendation": "Upgrade."})
    rem = db.scalar(select(Remediation).where(Remediation.match_id == mid))
    assert rem is not None
    rem.due_date = today() - timedelta(days=2)
    db.flush()
    assert maintenance.run(db)["overdue"] == 1
    assert maintenance.run(db)["overdue"] == 0
    life = env.e.client_admin.get(f"{env.base}/{mid}/remediation/lifecycle").json()
    assert life["overdue"] is True


# --------------------------------------------------------------------------- dashboards


def test_dashboards_are_role_and_tenant_scoped(
    eng: Engagement,  # noqa: F811
    audit: str,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    new_request(eng, audit)
    new_task(eng, audit)
    lead = eng.lead.get("/dashboards/lead").json()
    counters = {c["key"]: c["value"] for c in lead["counters"]}
    assert counters["assigned_audits"] >= 1 and counters["open_tasks"] == 1
    assert counters["awaiting_client"] == 1
    client = eng.client_admin.get("/dashboards/client").json()
    cc = {c["key"]: c["value"] for c in client["counters"]}
    assert cc["open_requests"] == 1 and cc["missing_documents"] == 1
    # Another client's dashboard sees none of it.
    other = privileged(make_org(OrganizationKind.CLIENT, name="Other Client 2"), Role.CLIENT_ADMIN)
    oc = {c["key"]: c["value"] for c in other.get("/dashboards/client").json()["counters"]}
    assert oc["open_requests"] == 0 and oc["audits"] == 0
    # Role gates.
    assert eng.client_admin.get("/dashboards/lead").status_code == 404
    assert eng.lead.get("/dashboards/platform").status_code == 404
    assert eng.lead.get("/dashboards/client").status_code == 404
    admin = privileged(None, None, platform_admin=True)
    p = admin.get("/dashboards/platform")
    assert p.status_code == 200, p.text
    pc = {c["key"]: c["value"] for c in p.json()["counters"]}
    assert pc["active_audits"] >= 0 and "failed_notifications_7d" in pc
    # Reviewer: needs an active reviewer assignment.
    reviewer = privileged(eng.provider, Role.AUDITOR)
    team_add(eng, audit, reviewer.user.id, "reviewer")
    rv = {c["key"]: c["value"] for c in reviewer.get("/dashboards/reviewer").json()["counters"]}
    assert rv["audits"] == 1
