"""Sprint 14 (R60) — following a client's risks across audits: what enters the client's
list when an audit is completed, what the client may do between audits (never a level),
sharing with the next audit, change over time across methodologies, reminders, report,
isolation between audit firms and the database guards.

Synthetic data only, through the HTTP API except the daily job, the report rendering and
the database-level checks.
"""

from __future__ import annotations

import uuid
from datetime import date, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.audit_domain import AuditStatus
from app.core.client_risks import Change, compare, reminder_step
from app.core.rbac import OrganizationKind, Permission, Role, has_permission
from app.models import (
    Audit,
    AuditRisk,
    ClientRisk,
    ClientRiskAssessment,
    ClientRiskEvent,
    ClientRiskShare,
    Membership,
    Notification,
    RiskAcceptance,
)
from app.services.operations import maintenance
from app.services.reports import templates as rtpl
from app.services.reports.render import render_html
from app.services.risks import following
from app.services.risks import register as reg_svc
from tests.conftest import LoggedIn
from tests.test_audits import Engagement, create_audit, eng, link, privileged  # noqa: F401
from tests.test_risks import Reg, code, new_methodology, publish, reg, share  # noqa: F401

today = date.today


def later(days: int) -> str:
    return str(today() + timedelta(days=days))


class Client:
    """The client's list, as one member sees it."""

    def __init__(self, s: LoggedIn, org_id: Any):
        self.s, self.base = s, f"/organizations/{org_id}/client-risks"

    def all(self) -> dict[str, Any]:
        r = self.s.get(self.base)
        assert r.status_code == 200, r.text
        return dict(r.json())

    def entry(self, title: str) -> dict[str, Any]:
        found = [e for e in self.all()["entries"] if e["title"] == title]
        assert len(found) == 1, found
        return self.get(found[0]["id"])

    def get(self, eid: str) -> dict[str, Any]:
        r = self.s.get(f"{self.base}/{eid}")
        assert r.status_code == 200, r.text
        return dict(r.json())

    def post(self, path: str, **body: Any) -> Any:
        return self.s.post(f"{self.base}{path}", json=body)

    def act(self, eid: str, action: str, **body: Any) -> Any:
        return self.post(f"/{eid}/{action}", version=self.get(eid)["version"], **body)

    def edit(self, eid: str, **body: Any) -> Any:
        return self.s.patch(
            f"{self.base}/{eid}", json={"version": self.get(eid)["version"], **body}
        )


@pytest.fixture
def cl(reg: Reg) -> Client:  # noqa: F811
    return Client(reg.e.client_admin, reg.e.client.id)


def finish(db: Session, rg: Reg, to: str = "COMPLETED") -> None:
    a = db.get(Audit, uuid.UUID(rg.aid))
    assert a is not None
    a.status = AuditStatus.REVIEW
    db.commit()
    who = rg.reviewer if to == "COMPLETED" else rg.e.lead
    r = who.post(f"/audits/{rg.aid}/transitions", json={"to_status": to, "reason": "Done here."})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == to


def rated(rg: Reg, title: str, li: int = 5, im: int = 4, **fields: Any) -> str:
    rid = str(rg.create(title=title, **fields)["id"])
    assert rg.rate(rid, "inherent", li, im).status_code == 200
    return rid


def next_audit(rg: Reg, e: Engagement | None = None, *, methodology: Any = None) -> Reg:  # noqa: F811
    """A second audit, by the same firm unless another engagement is given."""
    e = e or rg.e
    version = methodology or rg.version
    aid = str(create_audit(e, title="Second audit")["id"])
    if e is rg.e:
        r = e.lead.post(
            f"/audits/{aid}/team",
            json={"user_id": str(rg.reviewer.user.id), "role": "reviewer"},
        )
        assert r.status_code == 201, r.text
    r = e.lead.post(f"/audits/{aid}/risk-register", json={"methodology_version_id": version["id"]})
    assert r.status_code == 201, r.text
    return Reg(e, aid, rg.reviewer, version)


def other_firm(
    rg: Reg,
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> tuple[Engagement, Reg]:
    firm = make_org(OrganizationKind.PROVIDER, name="Rival Audit")
    link(db, firm, rg.e.client)
    e = Engagement(
        provider=firm,
        client=rg.e.client,
        lead=privileged(firm, Role.LEAD_AUDITOR),
        auditor=privileged(firm, Role.AUDITOR),
        client_admin=rg.e.client_admin,
        client_user=rg.e.client_user,
    )
    version = publish(e.lead, new_methodology(e.lead, firm.id))
    second = next_audit(rg, e, methodology=version)
    second.reviewer = privileged(firm, Role.AUDITOR)
    r = e.lead.post(
        f"/audits/{second.aid}/team",
        json={"user_id": str(second.reviewer.user.id), "role": "reviewer"},
    )
    assert r.status_code == 201, r.text
    return e, second


def shared(rg: Reg, s: LoggedIn | None = None) -> list[dict[str, Any]]:
    r = (s or rg.e.lead).get(f"{rg.base}/client-risks")
    assert r.status_code == 200, r.text
    return list(r.json())


def kinds(db: Session, s: LoggedIn) -> list[str]:
    return sorted(
        n.kind.value
        for n in db.scalars(select(Notification).where(Notification.user_id == s.user.id))
    )


# --------------------------------------------------------------------------- pure rules


def test_levels_compare_by_name_only_and_reminder_steps() -> None:
    assert compare("high", "medium") == Change.LOWER
    assert compare("low", "low") == Change.SAME and compare("low", "critical") == Change.HIGHER
    d = date(2030, 6, 30)
    assert [reminder_step(d, d - timedelta(days=n)) for n in (31, 30, 8, 7, 0, -1)] == [
        None,
        "30",
        "30",
        "7",
        "7",
        "expired",
    ]


def test_client_roles() -> None:
    manage, read = Permission.CLIENT_RISK_MANAGE, Permission.CLIENT_RISK_READ
    assert has_permission(Role.CLIENT_ADMIN, manage)
    assert not has_permission(Role.CLIENT_USER, manage)
    assert not has_permission(Role.VIEWER, manage)
    for role in (Role.CLIENT_ADMIN, Role.CLIENT_USER, Role.VIEWER):
        assert has_permission(role, read)
    for role in (Role.AUDITOR, Role.LEAD_AUDITOR):
        assert not has_permission(role, read) and not has_permission(role, manage)


# --------------------------------------------------------------------------- intake


def test_what_enters_the_list_when_an_audit_is_completed(
    reg: Reg,  # noqa: F811
    cl: Client,
    db: Session,
) -> None:
    e = reg.e
    kept = rated(
        reg,
        "Ransomware",
        owner_user_id=str(e.client_user.user.id),
        treatment="mitigate",
        treatment_plan="Offline backups.",
        due_date=later(20),
    )
    assert reg.move(kept, "TREATMENT_PLANNED").status_code == 200
    reg.create(title="Internal idea")  # never rated: internal to the team
    closed = rated(reg, "Settled")
    assert reg.move(closed, "CLOSED", "The service was retired.").status_code == 200
    share(reg)
    before = e.client_admin.get(f"{reg.base}/risk-register").json()

    b = reg.reviewer.get(f"{reg.base}/risk-register/before-completion").json()
    assert b["register_shared"] is True
    assert [r["title"] for r in b["open_risks"]] == ["Ransomware"]
    assert [r["title"] for r in b["unrated"]] == ["Internal idea"] and b["unused"] == []
    assert cl.all()["entries"] == []

    finish(db, reg)
    page = cl.all()
    assert [(x["label"], x["title"], x["level"]) for x in page["entries"]] == [
        ("CRK-001", "Ransomware", "critical")
    ]
    assert page["importable"] == [] and page["manage"] is True
    d = cl.entry("Ransomware")
    assert d["status"] == "OPEN" and d["treatment_plan"] == "Offline backups."
    assert d["owner"]["id"] == str(e.client_user.user.id) and d["owner_active"]
    assert d["due_date"] == later(20)
    assert [(a["level"], a["outcome"], a["change"]) for a in d["assessments"]] == [
        ("critical", "TREATMENT_PLANNED", None)
    ]
    # No auditor is named to the client by the intake.
    assert [(h["action"], h["actor"]) for h in d["history"]] == [("create", None)]
    # The audit's register is what it was, and still closed to changes.
    assert e.client_admin.get(f"{reg.base}/risk-register").json() == before
    r = e.client_user.post(
        f"{reg.base}/risks/{kept}/updates", json={"kind": "comment", "body": "Too late"}
    )
    assert r.status_code == 409 and code(r) == "audit.closed"
    assert "client_risks_received" in kinds(db, e.client_admin)
    assert "client_risks_received" not in kinds(db, e.client_user)


def test_a_register_never_shared_or_a_cancelled_audit_gives_nothing(
    reg: Reg,  # noqa: F811
    cl: Client,
    db: Session,
) -> None:
    rated(reg, "Hidden from the client")
    assert (
        reg.e.lead.get(f"{reg.base}/risk-register/before-completion").json()["register_shared"]
        is False
    )
    second = next_audit(reg)
    rated(second, "Cancelled")
    share(second)
    finish(db, reg)
    finish(db, second, "CANCELLED")
    page = cl.all()
    assert page["entries"] == [] and page["importable"] == []
    for aid in (reg.aid, second.aid):
        r = cl.post("/import", audit_id=aid)
        assert (r.status_code, r.json().get("count")) in ((200, 0), (404, None))
    assert cl.all()["entries"] == []


def test_audits_completed_before_are_brought_in_by_an_administrator(
    reg: Reg,  # noqa: F811
    cl: Client,
    db: Session,
) -> None:
    e = reg.e
    rated(reg, "Old one")
    rated(reg, "Old two", 1, 1)
    share(reg)
    # As it was before this sprint: completed without any intake.
    a = db.get(Audit, uuid.UUID(reg.aid))
    assert a is not None
    a.status = AuditStatus.COMPLETED
    db.commit()
    page = cl.all()
    assert page["entries"] == []
    assert [(i["audit"]["id"], i["risks"]) for i in page["importable"]] == [(reg.aid, 2)]
    user = Client(e.client_user, e.client.id)
    assert user.all()["importable"] == []  # only administrators may
    assert user.post("/import", audit_id=reg.aid).status_code == 403
    assert cl.post("/import", audit_id=reg.aid).json() == {"count": 2}
    assert cl.post("/import", audit_id=reg.aid).json() == {"count": 0}  # nothing twice
    page = cl.all()
    assert [x["label"] for x in page["entries"]] == ["CRK-001", "CRK-002"]
    assert page["importable"] == []
    running = next_audit(reg)
    assert cl.post("/import", audit_id=running.aid).status_code == 404


# --------------------------------------------------------------------------- between audits


@pytest.fixture
def followed(reg: Reg, cl: Client, db: Session) -> dict[str, Any]:  # noqa: F811
    rated(
        reg,
        "Ransomware",
        owner_user_id=str(reg.e.client_user.user.id),
        treatment="mitigate",
        treatment_plan="Offline backups.",
        due_date=later(20),
    )
    share(reg)
    finish(db, reg)
    return cl.entry("Ransomware")


def test_the_owner_reports_and_the_administrator_decides(
    reg: Reg,  # noqa: F811
    cl: Client,
    followed: dict[str, Any],
    db: Session,
    session_for: Any,
    make_user: Any,
) -> None:
    e, eid = reg.e, followed["id"]
    owner = Client(e.client_user, e.client.id)
    stranger = Client(session_for(make_user(e.client, Role.CLIENT_USER)), e.client.id)
    assert owner.get(eid)["respond"] and not stranger.get(eid)["respond"]
    r = stranger.act(eid, "updates", kind="progress", body="Not my risk.")
    assert r.status_code == 403 and code(r) == "risk.not_owner"
    assert owner.act(eid, "updates", kind="progress", body="Backups tested.").status_code == 201
    r = owner.act(eid, "updates", kind="due_date", body="Supplier delay.")
    assert r.status_code == 422 and code(r) == "client_risk.date_required"
    r = owner.act(
        eid, "updates", kind="due_date", body="Supplier delay.", proposed_due_date=later(-1)
    )
    assert r.status_code == 422 and code(r) == "risk.due_in_past"
    r = owner.act(
        eid, "updates", kind="due_date", body="Supplier delay.", proposed_due_date=later(60)
    )
    assert r.status_code == 201 and r.json()["due_date"] == later(20)  # a proposal only
    r = owner.act(
        eid, "updates", kind="due_date", body="Longer still.", proposed_due_date=later(90)
    )
    assert r.status_code == 409 and code(r) == "client_risk.proposal_open"
    uid = next(u["id"] for u in cl.get(eid)["updates"] if u["status"] == "OPEN")
    assert owner.act(eid, f"updates/{uid}/decision", decision="apply").status_code == 403
    r = cl.act(eid, f"updates/{uid}/decision", decision="decline")
    assert r.status_code == 422 and code(r) == "risk.note_required"
    r = cl.act(eid, f"updates/{uid}/decision", decision="apply")
    assert r.status_code == 200 and r.json()["due_date"] == later(60)
    r = cl.act(eid, f"updates/{uid}/decision", decision="apply")
    assert r.status_code == 409 and code(r) == "risk.update_not_open"

    # "Done" is a declaration: the level and the open count stay.
    r = owner.act(eid, "updates", kind="done", body="Plan carried out.")
    assert r.status_code == 201
    assert r.json()["status"] == "DECLARED_DONE" and r.json()["level"] == "critical"
    r = owner.act(eid, "updates", kind="done", body="Plan carried out.")
    assert r.status_code == 409 and code(r) == "client_risk.not_now"
    assert owner.act(eid, "updates", kind="reopen", body="A test failed.").json()["status"] == (
        "OPEN"
    )
    # Owner, plan and dates: the administrator. A stale page changes nothing.
    assert owner.edit(eid, due_date=later(5)).status_code == 403
    other = str(stranger.s.user.id)
    r = cl.edit(eid, owner_user_id=other, treatment_plan="New plan.")
    assert r.status_code == 200 and r.json()["owner"]["id"] == other
    assert "client_risk_assigned" in kinds(db, stranger.s)
    r = cl.s.patch(f"{cl.base}/{eid}", json={"version": 1, "due_date": later(9)})
    assert r.status_code == 409 and code(r) == "operations.stale_version"
    viewer = session_for(make_user(e.client, Role.VIEWER))
    r = cl.edit(eid, owner_user_id=str(viewer.user.id))
    assert r.status_code == 422 and code(r) == "client_risk.invalid_owner"
    r = cl.edit(eid, owner_user_id=str(e.lead.user.id))
    assert r.status_code == 422 and code(r) == "client_risk.invalid_owner"
    # Everything is in the history, and the level never moved.
    d = cl.get(eid)
    assert {h["action"] for h in d["history"]} == {
        "create", "progress", "due_date", "date_accepted", "done", "reopen", "update",
    }  # fmt: skip
    assert [a["level"] for a in d["assessments"]] == ["critical"]
    assert kinds(db, e.client_admin).count("client_risk_update") == 2  # the date, the "done"


def test_no_request_field_carries_a_level(cl: Client, followed: dict[str, Any]) -> None:
    eid = followed["id"]
    for extra in ({"level": "low"}, {"status": "CLOSED"}, {"accepted_until": later(5)}):
        assert cl.edit(eid, **extra).status_code == 422
        r = cl.act(eid, "updates", kind="progress", body="Trying.", **extra)
        assert r.status_code == 422
    assert cl.get(eid)["level"] == "critical" and cl.get(eid)["status"] == "OPEN"


# --------------------------------------------------------------------------- next audit


def test_full_cycle_over_two_audits(
    reg: Reg,  # noqa: F811
    cl: Client,
    followed: dict[str, Any],
    db: Session,
) -> None:
    e, eid = reg.e, followed["id"]
    assert cl.act(eid, "updates", kind="done", body="Plan carried out.").status_code == 201
    second = next_audit(reg)
    assert shared(second) == []
    assert cl.all()["running_audits"][0]["id"] == second.aid
    r = cl.post("/share", audit_id=second.aid, entry_ids=[eid])
    assert r.json() == {"count": 1}
    assert cl.post("/share", audit_id=second.aid, entry_ids=[eid]).json() == {"count": 0}
    assert "client_risks_shared" in kinds(db, e.lead)

    (x,) = shared(second)
    assert x["status"] == "SHARED" and x["risk_id"] is None
    assert x["entry"]["label"] == "CRK-001" and x["entry"]["status"] == "DECLARED_DONE"
    assert [(a["level"], a["audit_reference"] is not None) for a in x["entry"]["assessments"]] == [
        ("critical", True)
    ]
    assert [u["kind"] for u in x["entry"]["updates"]] == ["done"]
    # A warning for the lead, not a condition.
    b = e.lead.get(f"{second.base}/risk-register/before-completion").json()
    assert [u["entry"]["label"] for u in b["unused"]] == ["CRK-001"]

    assert e.auditor.post(f"{second.base}/client-risks/{x['share_id']}/pick").status_code in (
        403,
        404,
    )
    r = e.lead.post(f"{second.base}/client-risks/{x['share_id']}/pick")
    assert r.status_code == 201 and r.json()["risk"] == "RSK-001"
    rid = r.json()["risk_id"]
    r = e.lead.post(f"{second.base}/client-risks/{x['share_id']}/pick")
    assert r.status_code == 409 and code(r) == "client_risk.already_picked"
    # An ordinary risk of this audit, without a rating, linked to where it came from.
    risk = second.risk(rid)
    assert risk["status"] == "IDENTIFIED" and risk["inherent"] is None and risk["ratings"] == []
    assert risk["title"] == "Ransomware" and risk["treatment_plan"] == "Offline backups."
    assert risk["origin"]["label"] == "CRK-001" and risk["origin_id"] is None
    # The client can no longer take it back, and the list has not changed.
    sid = cl.get(eid)["shares"][0]["id"]
    r = cl.post(f"/{eid}/shares/{sid}/withdraw")
    assert r.status_code == 409 and code(r) == "client_risk.not_withdrawable"
    assert cl.get(eid)["level"] == "critical"

    assert second.rate(rid, "inherent", 2, 2).status_code == 200
    share(second)
    seen = e.client_admin.get(f"{second.base}/risks/{rid}").json()
    assert seen["origin_id"] == eid
    finish(db, second)
    page = cl.all()
    assert [x["label"] for x in page["entries"]] == ["CRK-001"]  # the same entry
    d = cl.get(eid)
    assert d["status"] == "OPEN" and d["declared_done_at"] is None
    assert [(a["level"], a["change"], a["methodology_changed"]) for a in d["assessments"]] == [
        ("critical", None, False),
        ("low", "lower", False),
    ]
    assert d["level"] == "low"
    # The team keeps what it saw when the audit ended; later client work stays private.
    frozen = shared(second)
    assert [a["level"] for a in frozen[0]["entry"]["assessments"]] == ["critical"]
    assert cl.act(eid, "updates", kind="progress", body="Private note.").status_code == 201
    assert shared(second) == frozen
    assert shared(reg) == []


def test_withdrawn_unused_and_closed_entries(
    reg: Reg,  # noqa: F811
    cl: Client,
    followed: dict[str, Any],
    db: Session,
) -> None:
    e, eid = reg.e, followed["id"]
    second = next_audit(reg)
    cl.post("/share", audit_id=second.aid, entry_ids=[eid])
    (x,) = shared(second)
    sid = cl.get(eid)["shares"][0]["id"]
    assert cl.post(f"/{eid}/shares/{sid}/withdraw").json()["shares"][0]["status"] == "WITHDRAWN"
    assert shared(second) == []
    assert e.lead.post(f"{second.base}/client-risks/{x['share_id']}/pick").status_code == 404
    assert cl.post("/share", audit_id=second.aid, entry_ids=[eid]).json() == {"count": 1}
    finish(db, second)  # with the entry shared and never used: allowed
    d = cl.get(eid)
    assert [s["status"] for s in d["shares"]] == ["UNUSED", "WITHDRAWN"]
    assert len(d["assessments"]) == 1 and d["level"] == "critical"
    r = cl.post("/share", audit_id=second.aid, entry_ids=[eid])
    assert r.status_code == 409 and code(r) == "client_risk.audit_ended"

    # A later audit closes it: closed in the list too, with the team's reason.
    third = next_audit(reg)
    cl.post("/share", audit_id=third.aid, entry_ids=[eid])
    (x,) = shared(third)
    rid = e.lead.post(f"{third.base}/client-risks/{x['share_id']}/pick").json()["risk_id"]
    r = third.move(rid, "CLOSED", "The file server was retired.")
    assert r.status_code == 422 and code(r) == "risk.rating_required"  # was an error 500
    assert third.rate(rid, "inherent", 1, 1).status_code == 200
    assert third.move(rid, "CLOSED", "The file server was retired.").status_code == 200
    share(third)
    finish(db, third)
    d = cl.get(eid)
    assert d["status"] == "CLOSED"
    last = d["assessments"][-1]
    assert last["outcome"] == "CLOSED" and last["closed_reason"] == "The file server was retired."
    r = cl.act(eid, "updates", kind="progress", body="More work.")
    assert r.status_code == 409 and code(r) == "client_risk.closed"
    fourth = next_audit(reg)
    assert cl.post("/share", audit_id=fourth.aid, entry_ids=[eid]).status_code == 409


def test_a_picked_risk_left_unrated_changes_nothing(
    reg: Reg,  # noqa: F811
    cl: Client,
    followed: dict[str, Any],
    db: Session,
) -> None:
    second = next_audit(reg)
    cl.post("/share", audit_id=second.aid, entry_ids=[followed["id"]])
    (x,) = shared(second)
    reg.e.lead.post(f"{second.base}/client-risks/{x['share_id']}/pick")
    share(second)
    b = reg.e.lead.get(f"{second.base}/risk-register/before-completion").json()
    assert [u["title"] for u in b["unrated"]] == ["Ransomware"]
    finish(db, second)
    assert len(cl.get(followed["id"])["assessments"]) == 1


# --------------------------------------------------------------------------- two firms


def test_two_audit_firms_see_only_what_the_client_shares(
    reg: Reg,  # noqa: F811
    cl: Client,
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    for title in ("Ransomware", "Data leak"):
        rated(reg, title)
    share(reg)
    finish(db, reg)
    rival, second = other_firm(reg, db, make_org, privileged)
    one, two = cl.entry("Ransomware"), cl.entry("Data leak")
    cl.act(one["id"], "updates", kind="progress", body="Backups tested.")

    # Neither firm reads the client's list; the rival does not reach the first audit.
    for s in (reg.e.lead, reg.reviewer, rival.lead, second.reviewer):
        for path in ("", "/record", f"/{one['id']}"):
            assert s.get(f"{cl.base}{path}").status_code == 404, path
        assert s.post(f"{cl.base}/import", json={"audit_id": reg.aid}).status_code == 404
    assert shared(second) == []
    assert rival.lead.get(f"{reg.base}/client-risks").status_code == 404
    assert rival.lead.get(f"{reg.base}/risk-register/before-completion").status_code == 404

    assert cl.post("/share", audit_id=second.aid, entry_ids=[one["id"]]).json() == {"count": 1}
    (x,) = shared(second)
    assert x["entry"]["title"] == "Ransomware"
    raw = rival.lead.get(f"{second.base}/client-risks").text
    ref = reg.e.lead.get(reg.base).json()["reference"]
    # The other firm, its audit and its people are not named; the other entry is absent.
    for secret in ("Audit Firm", ref, "Data leak", two["id"], reg.e.lead.user.full_name, reg.aid):
        assert secret not in raw, secret
    assert x["entry"]["assessments"][0]["audit_reference"] is None
    assert x["entry"]["assessments"][0]["methodology"] is None
    assert reg.e.lead.get(f"{second.base}/client-risks").status_code == 404
    assert reg.e.lead.post(f"{second.base}/client-risks/{x['share_id']}/pick").status_code == 404
    # The client does not use the team's view; a share id of one audit fits no other.
    assert reg.e.client_admin.get(f"{second.base}/client-risks").status_code == 404
    third = next_audit(reg)
    assert reg.e.lead.post(f"{third.base}/client-risks/{x['share_id']}/pick").status_code == 404

    rid = rival.lead.post(f"{second.base}/client-risks/{x['share_id']}/pick").json()["risk_id"]
    assert second.rate(rid, "inherent", 1, 1).status_code == 200
    share(second)
    finish(db, second)
    d = cl.get(one["id"])
    assert [
        (a["audit"]["provider"], a["level"], a["methodology_changed"]) for a in d["assessments"]
    ] == [("Audit Firm", "critical", False), ("Rival Audit", "low", True)]
    # The first firm learns nothing of the second one's result.
    assert shared(reg) == []
    first = reg.register().json()["risks"]
    assert {r["inherent"]["level"] for r in first} == {"critical"}


def test_another_client_and_other_members(
    reg: Reg,  # noqa: F811
    cl: Client,
    followed: dict[str, Any],
    db: Session,
    make_org: Any,
    make_user: Any,
    session_for: Any,
    privileged: Any,  # noqa: F811
) -> None:
    eid = followed["id"]
    beta = make_org(OrganizationKind.CLIENT, name="Beta Client")
    link(db, reg.e.provider, beta)
    admin = privileged(beta, Role.CLIENT_ADMIN)
    mine = Client(admin, beta.id)
    assert mine.all()["entries"] == []
    assert admin.get(f"{cl.base}").status_code == 404
    assert admin.get(f"{mine.base}/{eid}").status_code == 404
    for path, body in (
        ("/import", {"audit_id": reg.aid}),
        ("/share", {"audit_id": reg.aid, "entry_ids": [eid]}),
        (f"/{eid}/updates", {"version": 1, "kind": "progress", "body": "Hello there"}),
        (f"/{eid}/merge", {"version": 1, "into_id": eid}),
        (f"/{eid}/unmerge", {"version": 1}),
    ):
        assert mine.post(path, **body).status_code == 404, path
    # An audit of another client cannot be given this client's entries, nor the reverse.
    foreign = create_audit(
        Engagement(reg.e.provider, beta, reg.e.lead, reg.e.auditor, admin, admin)
    )
    assert cl.post("/share", audit_id=foreign["id"], entry_ids=[eid]).status_code == 404
    r = mine.post("/share", audit_id=foreign["id"], entry_ids=[eid])
    assert r.status_code == 422 and code(r) == "client_risk.unknown"
    # A platform administrator without a membership has no access.
    root = privileged(None, None, platform_admin=True)
    assert root.get(cl.base).status_code == 403
    # A viewer reads, and only reads.
    viewer = Client(session_for(make_user(reg.e.client, Role.VIEWER)), reg.e.client.id)
    assert viewer.get(eid)["respond"] is False
    assert viewer.act(eid, "updates", kind="progress", body="Hello there").status_code == 403
    assert viewer.post("/share", audit_id=reg.aid, entry_ids=[eid]).status_code == 403


# --------------------------------------------------------------------------- the same risk


def test_two_entries_marked_as_the_same_risk_and_undone(
    reg: Reg,  # noqa: F811
    cl: Client,
    followed: dict[str, Any],
    db: Session,
) -> None:
    second = next_audit(reg)
    rated(second, "Crypto-locker", 1, 1)
    rated(second, "Something else")
    share(second)
    finish(db, second)
    old, new, third = followed, cl.entry("Crypto-locker"), cl.entry("Something else")
    r = cl.act(new["id"], "merge", into_id=old["id"])
    assert r.status_code == 409 and code(r) == "client_risk.keep_latest"
    r = cl.act(new["id"], "merge", into_id=third["id"])
    assert r.status_code == 409 and code(r) == "client_risk.same_audit"
    assert cl.act(old["id"], "merge", into_id=old["id"]).status_code == 422
    r = cl.act(old["id"], "merge", into_id=new["id"])
    assert r.status_code == 200 and r.json()["merged_into"] == new["label"]
    kept = cl.get(new["id"])
    assert [s["label"] for s in kept["same_as"]] == [old["label"]]
    assert [(a["entry"], a["level"], a["change"]) for a in kept["assessments"]] == [
        (old["label"], "critical", None),
        (new["label"], "low", "lower"),
    ]
    assert kept["level"] == "low"
    r = cl.act(old["id"], "updates", kind="progress", body="More work.")
    assert r.status_code == 409 and code(r) == "client_risk.merged"
    assert cl.act(new["id"], "merge", into_id=third["id"]).status_code == 409  # no chains
    c = {x["key"]: x["value"] for x in cl.s.get("/dashboards/client").json()["counters"]}
    assert c["client_risks_open"] == 2 and c["client_risks_high"] == 1  # counted once
    assert cl.act(old["id"], "unmerge").status_code == 200
    assert cl.act(old["id"], "unmerge").status_code == 409
    assert len(cl.get(new["id"])["assessments"]) == 1
    c = {x["key"]: x["value"] for x in cl.s.get("/dashboards/client").json()["counters"]}
    assert c["client_risks_open"] == 3 and c["client_risks_high"] == 2


# --------------------------------------------------------------------------- acceptances


def accept(rg: Reg, rid: str, until: date, db: Session) -> None:
    owner = rg.e.client_user
    r = owner.post(
        f"{rg.base}/risks/{rid}/acceptance",
        json={
            "version": rg.risk(rid)["version"],
            "justification": "Cheaper to accept.",
            "review_until": str(today() + timedelta(days=60)),
        },
    )
    assert r.status_code in (200, 201), r.text
    acc = db.scalar(select(RiskAcceptance).where(RiskAcceptance.risk_id == uuid.UUID(rid)))
    assert acc is not None and acc.status == "APPROVED"
    acc.review_until = until
    db.commit()


def test_acceptances_run_out_with_reminders_and_nothing_reopens(
    reg: Reg,  # noqa: F811
    cl: Client,
    db: Session,
) -> None:
    e = reg.e
    rid = rated(reg, "Small one", 1, 1, owner_user_id=str(e.client_user.user.id))
    share(reg)
    until = today() + timedelta(days=30)
    accept(reg, rid, until, db)
    # Running audit: the owner and the lead auditor, once per step.
    assert following.remind(db, today() - timedelta(days=1)) == 0
    assert following.remind(db, today()) == 2 and following.remind(db, today()) == 0
    assert "risk_acceptance_expiring" in kinds(db, e.lead)
    finish(db, reg)
    d = cl.entry("Small one")
    assert d["status"] == "ACCEPTED" and d["accepted_until"] == str(until)
    assert not d["acceptance_expired"]
    lead_before = kinds(db, e.lead)
    # The client's list: the owner and the administrator, at 30 and 7 days, then once more.
    assert [
        following.remind(db, until - timedelta(days=n)) for n in (31, 30, 20, 7, 1, 0, -1, -9)
    ] == [0, 2, 0, 2, 0, 0, 2, 0]
    assert kinds(db, e.client_user).count("risk_acceptance_expired") == 1
    assert kinds(db, e.lead) == lead_before
    row = db.get(ClientRisk, uuid.UUID(d["id"]))
    assert row is not None
    row.accepted_until = today() - timedelta(days=1)
    db.commit()
    d = cl.entry("Small one")
    assert d["acceptance_expired"] and d["status"] == "ACCEPTED"
    c = {x["key"]: x["value"] for x in cl.s.get("/dashboards/client").json()["counters"]}
    assert c["client_risks_acceptance_expired"] == 1 and c["client_risks_open"] == 0
    r = cl.act(d["id"], "updates", kind="done", body="Trying to close.")
    assert r.status_code == 409 and code(r) == "client_risk.not_now"


def test_reminders_go_to_someone_who_can_act(
    reg: Reg,  # noqa: F811
    cl: Client,
    followed: dict[str, Any],
    db: Session,
) -> None:
    e, eid = reg.e, followed["id"]
    r = db.get(AuditRisk, uuid.UUID(cl.get(eid)["assessments"][0]["risk_id"]))
    assert r is not None
    # The frozen register of a completed audit no longer sends treatment reminders.
    assert maintenance.run(db, now=None)["risk_treatments_due"] == 0
    due = today() + timedelta(days=20)
    n = len(kinds(db, e.lead))
    assert following.remind(db, due - timedelta(days=8)) == 0
    assert following.remind(db, due - timedelta(days=7)) == 1  # the owner
    assert following.remind(db, due) == 0
    assert following.remind(db, due + timedelta(days=1)) == 2  # late: administrators too
    note = db.scalar(
        select(Notification)
        .where(
            Notification.user_id == e.client_user.user.id, Notification.kind == "client_risk_due"
        )
        .limit(1)
    )
    assert note is not None and note.link == f"/app/client-risks/{eid}"
    assert len(kinds(db, e.lead)) == n  # the audit firm hears nothing
    # The owner leaves: administrators are told once, and get the reminders.
    m = db.scalar(select(Membership).where(Membership.user_id == e.client_user.user.id))
    assert m is not None
    m.is_active = False
    db.commit()
    assert not cl.get(eid)["owner_active"]
    following.remind(db, today())
    assert kinds(db, e.client_admin).count("client_risk_owner_missing") == 1
    assert following.remind(db, today()) == 0


def test_reminders_of_a_running_audit_are_unchanged(reg: Reg, db: Session) -> None:  # noqa: F811
    rid = rated(
        reg,
        "Due soon",
        owner_user_id=str(reg.e.client_admin.user.id),
        treatment="avoid",
        treatment_plan="Retire it.",
        due_date=later(1),
    )
    reg.move(rid, "TREATMENT_PLANNED")
    share(reg)
    assert reg_svc.due_reminders(db, today()) == 1
    finish(db, reg)
    row = db.get(AuditRisk, uuid.UUID(rid))
    assert row is not None
    row.due_notified_on = None
    db.commit()
    assert reg_svc.due_reminders(db, today()) == 0


# --------------------------------------------------------------------------- report, record


def test_report_shows_the_earlier_level_and_what_was_declared(
    reg: Reg,  # noqa: F811
    cl: Client,
    followed: dict[str, Any],
    db: Session,
) -> None:
    eid = followed["id"]
    cl.act(eid, "updates", kind="done", body="<b>Plan</b> carried out.")
    second = next_audit(reg)
    cl.post("/share", audit_id=second.aid, entry_ids=[eid])
    (x,) = shared(second)
    rid = reg.e.lead.post(f"{second.base}/client-risks/{x['share_id']}/pick").json()["risk_id"]
    second.rate(rid, "inherent", 2, 2)
    fresh = rated(second, "New here")
    audit = db.get(Audit, uuid.UUID(second.aid))
    assert audit is not None and fresh
    section = reg_svc.snapshot_section(db, audit)
    assert section is not None
    earlier = {r["title"]: r["earlier"] for r in section["risks"]}
    assert earlier["New here"] is None and earlier["Ransomware"]["label"] == "CRK-001"
    assert rtpl.CURRENT_TEMPLATE[rtpl.ReportKind.RISK_REGISTER] == ("risk_register", 3)
    fn = dict(rtpl.TEMPLATES[("risk_register", 3)].sections)["risk_carried"]
    for lang, words in (
        ("ro", ("critic (", "scăzut (mai scăzut)", "tratare declarată încheiată")),
        ("en", ("critical (", "low (lower)", "treatment declared done")),
    ):
        ctx = rtpl.Context(
            {"audit": {"reference": "AUD-1", "title": "T"}, "risk_register": section},
            {"report_id": "x" * 8, "number": 1},
            {},
            {},
            lang,
            False,
        )
        html = render_html(rtpl.Document("t", "s", False, lang, "h", fn(ctx))).decode()
        for w in words:
            assert w in html, w
        assert "<b>Plan</b>" not in html and "&lt;b&gt;Plan" in html
        assert "New here" not in html
    # Earlier template versions, used by reports already generated, are untouched.
    assert "risk_carried" not in rtpl.TEMPLATES[("risk_register", 2)].section_keys()
    # The snapshot of the register after completion keeps what was seen then.
    share(second)
    finish(db, second)
    cl.act(eid, "updates", kind="progress", body="Private note.")
    after = reg_svc.snapshot_section(db, audit)
    assert after is not None
    assert {r["title"]: r["earlier"] for r in after["risks"]} == earlier


def test_the_list_as_a_record(
    reg: Reg,  # noqa: F811
    cl: Client,
    db: Session,
) -> None:
    rated(reg, "<script>alert(1)</script>", treatment_plan="Plan & more", treatment="mitigate")
    share(reg)
    finish(db, reg)
    for locale, word in (
        ("ro", "neverificată de un auditor"),
        ("en", "not verified by an"),
    ):
        r = cl.s.get(f"{cl.base}/record?locale={locale}")
        assert r.status_code == 200 and word in r.text
        assert "CRK-001" in r.text and "<script>" not in r.text and "&lt;script&gt;" in r.text
        assert "Plan &amp; more" in r.text and "client_risk.record" not in r.text
        assert "sandbox" in r.headers["content-security-policy"]
        assert r.headers["cache-control"] == "no-store"


# --------------------------------------------------------------------------- database


def test_the_database_guards_the_list(
    reg: Reg,  # noqa: F811
    cl: Client,
    followed: dict[str, Any],
    db: Session,
    make_org: Any,
) -> None:
    eid = followed["id"]
    cl.act(eid, "updates", kind="progress", body="Backups tested.")
    second = next_audit(reg)
    cl.post("/share", audit_id=second.aid, entry_ids=[eid])
    sid = cl.get(eid)["shares"][0]["id"]
    cl.post(f"/{eid}/shares/{sid}/withdraw")
    beta = make_org(OrganizationKind.CLIENT, name="Beta Client")
    db.commit()
    refused = [
        # A level, an acceptance or a closing only through an audit's outcome.
        "UPDATE client_risks SET status = 'CLOSED' WHERE id = :e",
        "UPDATE client_risks SET status = 'ACCEPTED' WHERE id = :e",
        "UPDATE client_risks SET number = 9 WHERE id = :e",
        "UPDATE client_risks SET organization_id = :o WHERE id = :e",
        "DELETE FROM client_risks WHERE id = :e",
        "UPDATE client_risk_assessments SET level = 'low' WHERE client_risk_id = :e",
        "DELETE FROM client_risk_assessments WHERE client_risk_id = :e",
        "UPDATE client_risk_events SET note = 'x' WHERE client_risk_id = :e",
        "DELETE FROM client_risk_events WHERE client_risk_id = :e",
        "UPDATE client_risk_updates SET body = 'x' WHERE client_risk_id = :e",
        "DELETE FROM client_risk_updates WHERE client_risk_id = :e",
        "UPDATE client_risk_shares SET status = 'SHARED', ended_at = NULL"
        " WHERE client_risk_id = :e",
        "DELETE FROM client_risk_shares WHERE client_risk_id = :e",
        "TRUNCATE client_risk_updates",
        "TRUNCATE client_risk_events",
    ]
    for stmt in refused:
        with pytest.raises(DBAPIError), db.begin_nested():
            db.execute(text(stmt), {"e": eid, "o": str(beta.id)})
    # A share, an assessment or an origin of another client's audit: a foreign key.
    foreign = create_audit(
        Engagement(
            reg.e.provider, reg.e.client, reg.e.lead, reg.e.auditor, reg.e.client_admin,
            reg.e.client_user,
        )
    )  # fmt: skip
    with pytest.raises(DBAPIError), db.begin_nested():
        db.add(
            ClientRiskShare(
                client_risk_id=uuid.UUID(eid),
                organization_id=beta.id,
                audit_id=uuid.UUID(foreign["id"]),
                status="SHARED",
            )
        )
        db.flush()
    assert db.scalar(select(func.count()).select_from(ClientRiskAssessment)) == 1
    assert (db.scalar(select(func.count()).select_from(ClientRiskEvent)) or 0) >= 4


def test_actions_are_logged_without_texts(
    cl: Client, followed: dict[str, Any], db: Session
) -> None:
    cl.act(followed["id"], "updates", kind="progress", body="Very private words.")
    rows = db.execute(
        text("SELECT action, details::text FROM audit_events WHERE action LIKE 'client_risk.%'")
    ).all()
    assert [r[0] for r in rows] == ["client_risk.progress"]
    assert "private" not in str(rows)
