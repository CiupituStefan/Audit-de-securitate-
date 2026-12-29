"""Sprint 16 — a client's problems to fix across audits: what enters the list when an
audit is completed, what the client may do between audits (never a verification), one
truth with the vulnerability's own page, verification by the original team and by the team
of a new audit, isolation between audit firms, KEV, acceptances, reminders, report,
retention and the database guards.

Synthetic data only, through the HTTP API except the daily jobs, the report rendering, the
database-level checks and the findings of the second audits (inserted: no scan runs there).
"""

from __future__ import annotations

import uuid
from datetime import date, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.audit_domain import AuditStatus
from app.core.client_fixes import FixStatus, replay, severity_of_level, vulnerability_key
from app.core.rbac import OrganizationKind, Permission, Role, has_permission
from app.core.retention import RetentionClass
from app.core.technical import (
    CheckOutcome,
    Confidence,
    EvidenceValidation,
    ExecutionLocation,
    FindingStatus,
    Severity,
)
from app.core.vuln import FeedSource, RiskLevel, SyncTrigger, VulnStatus
from app.db.base import utcnow
from app.models import (
    Audit,
    AuditEvent,
    ClientFix,
    ClientFixEvent,
    ClientFixOccurrence,
    ClientFixShare,
    ClientFixVerification,
    Membership,
    Notification,
    OperationFile,
    Remediation,
    TechnicalEvidence,
    TechnicalFinding,
    TechnicalTask,
    User,
    Vulnerability,
    VulnerabilityException,
    VulnerabilityMatch,
)
from app.services.fixes import following as svc
from app.services.reports import templates as rtpl
from app.services.reports.render import render_html
from app.services.retention import eligibility
from app.services.vuln import feeds
from app.services.vuln.workflow import exception_maintenance
from tests.conftest import LoggedIn
from tests.test_audits import Engagement, create_audit, link
from tests.test_client_risks import Client, code, kinds, later
from tests.test_contestations import confirm_match
from tests.test_documents_av import INFECTED_PDF, PDF
from tests.test_reports import Rep, cloud, eng, privileged, rep  # noqa: F401
from tests.test_vuln_workflow import exc_body

FINDING = "tls.cert_expired"
NOTE = "Checked again on the host."


class Fixes(Client):
    def __init__(self, s: LoggedIn, org_id: Any):
        super().__init__(s, org_id)
        self.base = f"/organizations/{org_id}/client-fixes"

    def of(self, kind: str) -> dict[str, Any]:
        (e,) = [x for x in self.all()["entries"] if x["kind"] == kind]
        return self.get(e["id"])

    def update(self, eid: str, kind: str, body: str = "Written by the client.", **kw: Any) -> Any:
        return self.act(eid, "updates", kind=kind, body=body, **kw)

    def ok(self, eid: str, kind: str, **kw: Any) -> dict[str, Any]:
        r = self.update(eid, kind, **kw)
        assert r.status_code == 201, r.text
        return dict(r.json())

    def upload(self, eid: str, data: bytes = PDF, name: str = "proof.pdf") -> Any:
        return self.s.post(
            f"{self.base}/{eid}/files", files={"file": (name, data, "application/pdf")}
        )


@pytest.fixture
def cl(rep: Rep) -> Fixes:  # noqa: F811
    return Fixes(rep.e.client_admin, rep.e.client.id)


def complete(db: Session, s: LoggedIn, aid: str, to: str = "COMPLETED") -> None:
    a = db.get(Audit, uuid.UUID(aid))
    assert a is not None
    a.status = AuditStatus.REVIEW
    db.commit()
    r = s.post(f"/audits/{aid}/transitions", json={"to_status": to, "reason": "Done here."})
    assert r.status_code == 200, r.text
    db.expire_all()


@pytest.fixture
def left(rep: Rep, cl: Fixes, db: Session) -> tuple[str, str]:  # noqa: F811
    """A completed audit with one finding and one vulnerability still to fix."""
    confirm_match(rep)
    complete(db, rep.reviewer, rep.audit_id)
    return cl.of("finding")["id"], cl.of("vulnerability")["id"]


def next_audit(rep: Rep, e: Engagement | None = None) -> str:  # noqa: F811
    e = e or rep.e
    aid = str(create_audit(e, title="Second audit")["id"])
    if e is rep.e:
        r = e.lead.post(
            f"/audits/{aid}/team",
            json={"user_id": str(rep.reviewer.user.id), "role": "reviewer"},
        )
        assert r.status_code == 201, r.text
    return aid


def other_firm(rep: Rep, db: Session, make_org: Any, privileged: Any) -> tuple[Engagement, str]:  # noqa: F811
    firm = make_org(OrganizationKind.PROVIDER, name="Rival Audit")
    link(db, firm, rep.e.client)
    e = Engagement(
        provider=firm,
        client=rep.e.client,
        lead=privileged(firm, Role.LEAD_AUDITOR),
        auditor=privileged(firm, Role.AUDITOR),
        client_admin=rep.e.client_admin,
        client_user=rep.e.client_user,
    )
    aid = next_audit(rep, e)
    r = e.lead.post(
        f"/audits/{aid}/team", json={"user_id": str(e.auditor.user.id), "role": "reviewer"}
    )
    assert r.status_code == 201, r.text
    return e, aid


def found_again(db: Session, rep: Rep, aid: str, **over: Any) -> TechnicalFinding:  # noqa: F811
    """The same finding, confirmed by the team of another audit."""
    old = db.get(TechnicalFinding, uuid.UUID(rep.findings[FINDING]["id"]))
    assert old is not None
    f = TechnicalFinding(
        **{
            "audit_id": uuid.UUID(aid),
            "organization_id": old.organization_id,
            "asset_id": old.asset_id,
            "target": old.target,
            "fingerprint": old.fingerprint,
            "rule_id": old.rule_id,
            "category": old.category,
            "severity": Severity.CRITICAL,
            "confidence": Confidence.HIGH,
            "status": FindingStatus.CONFIRMED,
            "source": ExecutionLocation.CLOUD,
            "scanner": "test",
            "params": {},
            "references": [],
            "first_seen_at": utcnow(),
            "last_seen_at": utcnow(),
            "occurrences": 1,
            **over,
        }
    )
    db.add(f)
    db.commit()
    return f


def evidence(db: Session, rep: Rep, aid: str, **over: Any) -> str:  # noqa: F811
    """Technical evidence of an audit, collected now."""
    old = db.scalars(select(TechnicalEvidence).order_by(TechnicalEvidence.received_at)).first()
    assert old is not None
    task = db.get(TechnicalTask, old.task_id)
    assert task is not None
    copy = {
        c.key: getattr(task, c.key)
        for c in TechnicalTask.__table__.columns
        if c.key not in ("id", "nonce", "execution_id", "audit_id")
    }
    t = TechnicalTask(audit_id=uuid.UUID(aid), **copy)
    db.add(t)
    db.flush()
    row = {
        "audit_id": uuid.UUID(aid),
        "organization_id": old.organization_id,
        "asset_id": old.asset_id,
        "task_id": t.id,
        "source": ExecutionLocation.CLOUD,
        "check_type": "tls.certificate",
        "target": old.target,
        "collected_at": utcnow(),
        "received_at": utcnow(),
        "scanner_name": "test",
        "scanner_version": "1",
        "profile_key": old.profile_key,
        "profile_version": old.profile_version,
        "outcome": CheckOutcome(old.outcome),
        "sha256": "0" * 64,
        "size_bytes": 1,
        "storage_key": f"test/{uuid.uuid4()}",
        "validation": EvidenceValidation.RECEIVED,
        "provenance": {},
        **over,
    }
    ev = TechnicalEvidence(**row)
    db.add(ev)
    db.commit()
    return str(ev.id)


def team(s: LoggedIn, aid: str) -> list[dict[str, Any]]:
    r = s.get(f"/audits/{aid}/client-fixes")
    assert r.status_code == 200, r.text
    return list(r.json())


def verify(s: LoggedIn, aid: str, eid: str, result: str, note: str = NOTE, **kw: Any) -> Any:
    return s.post(
        f"/audits/{aid}/client-fixes/{eid}/verifications",
        json={"result": result, "note": note, **kw},
    )


def team_file(s: LoggedIn, aid: str, eid: str, data: bytes = PDF) -> Any:
    return s.post(
        f"/audits/{aid}/client-fixes/{eid}/files",
        files={"file": ("check.pdf", data, "application/pdf")},
    )


def share(cl: Fixes, aid: str, *ids: str) -> Any:
    return cl.post("/share", audit_id=aid, entry_ids=list(ids))


def match_of(db: Session, rep: Rep) -> VulnerabilityMatch:  # noqa: F811
    m = db.get(VulnerabilityMatch, uuid.UUID(rep.match_id), populate_existing=True)
    assert m is not None
    return m


# --------------------------------------------------------------------------- pure rules


def test_status_replay_severity_and_identity() -> None:
    up, res = (lambda k: ("update", k)), (lambda r: ("result", r))
    o = FixStatus.OPEN
    assert replay(o, []) == FixStatus.OPEN
    assert replay(o, [up("progress")]) == FixStatus.IN_PROGRESS
    assert replay(o, [up("done"), up("progress")]) == FixStatus.DECLARED_FIXED
    assert replay(o, [up("done"), up("reopen")]) == FixStatus.IN_PROGRESS
    assert replay(o, [up("done"), res("NOT_VERIFIED")]) == FixStatus.DECLARED_FIXED
    assert replay(o, [up("done"), res("FIXED"), res("NOT_FIXED")]) == FixStatus.OPEN
    # Not assessed is never shown as low.
    assert severity_of_level(None) is None
    assert severity_of_level(RiskLevel.CRITICAL) == Severity.CRITICAL
    a, b = uuid.uuid4(), uuid.uuid4()
    k = vulnerability_key(a, "CVE-2021-41773", "HTTP  Server")
    assert k == vulnerability_key(a, "cve-2021-41773", "http server")
    assert k != vulnerability_key(b, "CVE-2021-41773", "HTTP Server")
    assert k != vulnerability_key(a, "CVE-2021-42013", "HTTP Server")


def test_who_may_do_what() -> None:
    read, work, manage = (
        Permission.CLIENT_FIX_READ,
        Permission.CLIENT_FIX_WORK,
        Permission.CLIENT_FIX_MANAGE,
    )
    allowed = {
        r: [p for p in (read, work, manage) if has_permission(r, p)]
        for r in Role
        if has_permission(r, read)
    }
    # Granted to every permission, but the routes ask for a client organisation too.
    assert allowed.pop(Role.ORG_ADMIN) == [read, work, manage]
    assert allowed == {
        Role.CLIENT_ADMIN: [read, work, manage],
        Role.CLIENT_USER: [read, work],
        Role.VIEWER: [read],
    }


# --------------------------------------------------------------------------- entering


def test_what_enters_when_an_audit_is_completed(rep: Rep, cl: Fixes, db: Session) -> None:  # noqa: F811
    confirm_match(rep)
    before = rep.e.lead.get(f"/audits/{rep.audit_id}/client-fixes/before-completion").json()
    assert sorted(x["kind"] for x in before["to_fix"]) == ["finding", "vulnerability"]
    assert before["unverified"] == [] and cl.all()["entries"] == []
    # The client is not shown the auditors' list.
    r = cl.s.get(f"/audits/{rep.audit_id}/client-fixes/before-completion")
    assert r.status_code == 404

    complete(db, rep.reviewer, rep.audit_id)
    rows = cl.all()["entries"]
    # Only what a person confirmed: rejected and merely detected findings stay out.
    assert len(rows) == 2 < len(rep.findings) + 1
    assert [r["label"] for r in rows] == ["REM-001", "REM-002"]
    f, v = cl.of("finding"), cl.of("vulnerability")
    assert (f["rule_id"], f["status"], f["severity"]) == (FINDING, "OPEN", "high")
    assert f["recommendation"] and f["due_date"] is None
    assert (v["cve"], v["status"], v["kev"]) == ("CVE-2021-41773", "OPEN", True)
    assert v["title"] == "CVE-2021-41773 — apache:http_server"
    assert v["due_date"] == later(30) and v["recommendation"] == "Upgrade the web server."
    assert v["occurrences"][0]["priority"] == "P2"
    assert v["cvss_now"] == v["occurrences"][0]["cvss_score"]
    assert v["severity"] in ("critical", "high")
    # Nothing about it changes the audit.
    old = db.get(TechnicalFinding, uuid.UUID(f["occurrences"][0]["finding_id"]))
    assert old is not None and old.status == FindingStatus.CONFIRMED
    assert "client_fixes_received" in kinds(db, rep.e.client_admin)
    after = rep.e.lead.get(f"/audits/{rep.audit_id}/client-fixes/before-completion").json()
    assert after == {"to_fix": [], "unverified": []}


def test_a_cancelled_audit_leaves_nothing(rep: Rep, cl: Fixes, db: Session) -> None:  # noqa: F811
    confirm_match(rep)
    complete(db, rep.e.lead, rep.audit_id, "CANCELLED")
    assert cl.all()["entries"] == [] and cl.all()["importable"] == []


def test_audits_completed_before_are_brought_in_by_an_administrator(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    db: Session,
) -> None:
    confirm_match(rep)
    a = db.get(Audit, uuid.UUID(rep.audit_id))
    assert a is not None
    a.status, a.status_changed_at = AuditStatus.COMPLETED, utcnow() - timedelta(days=90)
    db.commit()
    (i,) = cl.all()["importable"]
    assert (i["audit"]["id"], i["problems"]) == (rep.audit_id, 2)
    user = Fixes(rep.e.client_user, rep.e.client.id)
    assert user.all()["importable"] == []
    assert user.post("/import", audit_id=rep.audit_id).status_code == 403
    assert cl.post("/import", audit_id=str(uuid.uuid4())).status_code == 404
    assert cl.post("/import", audit_id=rep.audit_id).json() == {"count": 2}
    assert cl.post("/import", audit_id=rep.audit_id).json() == {"count": 0}
    assert cl.all()["importable"] == []


def test_an_older_audit_brought_in_late_changes_only_the_history(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    db: Session,
) -> None:
    # The older audit was completed before the list existed; a newer one enters first.
    a = db.get(Audit, uuid.UUID(rep.audit_id))
    assert a is not None
    a.status, a.status_changed_at = AuditStatus.COMPLETED, utcnow() - timedelta(days=90)
    db.commit()
    second = next_audit(rep)
    found_again(db, rep, second)
    complete(db, rep.reviewer, second)
    e = cl.of("finding")
    cl.ok(e["id"], "done")
    assert cl.post("/import", audit_id=rep.audit_id).json() == {"count": 1}
    e = cl.get(e["id"])
    assert (e["status"], e["severity"]) == ("DECLARED_FIXED", "critical")
    assert [o["severity"] for o in e["occurrences"]] == ["high", "critical"]


# --------------------------------------------------------------------------- the client


def test_the_owner_works_and_the_administrator_decides(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
    login: Any,
    make_user: Any,
) -> None:
    fid, _ = left
    user = Fixes(rep.e.client_user, rep.e.client.id)
    assert user.get(fid)["work"] is False and user.get(fid)["owners"] == []
    assert code(user.update(fid, "progress")) == "client_fix.not_owner"
    assert user.edit(fid, plan="x").status_code == 403
    r = cl.edit(fid, owner_user_id=str(rep.e.client_user.user.id), plan="Renew it.")
    assert r.status_code == 200, r.text
    assert "client_fix_assigned" in kinds(db, rep.e.client_user)
    assert user.get(fid)["work"] is True
    # Invalid values.
    assert code(cl.edit(fid, owner_user_id=str(rep.e.lead.user.id))) == "client_fix.invalid_owner"
    assert code(cl.edit(fid, due_date=later(-1))) == "client_fix.due_in_past"
    assert code(cl.edit(fid, client_risk_id=str(uuid.uuid4()))) == "client_fix.unknown_risk"
    # Progress, then a new date the administrator decides.
    assert user.ok(fid, "progress")["status"] == "IN_PROGRESS"
    assert code(user.update(fid, "progress", body="abc ")) == "client_fix.note_required"
    assert code(user.update(fid, "due_date")) == "client_fix.date_required"
    user.ok(fid, "due_date", proposed_due_date=later(20))
    assert code(user.update(fid, "due_date", proposed_due_date=later(21))) == (
        "client_fix.proposal_open"
    )
    e = cl.get(fid)
    assert e["proposal_open"] and e["due_date"] is None
    uid = next(u["id"] for u in e["updates"] if u["status"] == "OPEN")
    assert user.act(fid, f"updates/{uid}/decision", decision="apply").status_code == 403
    r = cl.act(fid, f"updates/{uid}/decision", decision="decline")
    assert code(r) == "client_fix.note_required"
    r = cl.act(fid, f"updates/{uid}/decision", decision="apply")
    assert r.status_code == 200 and r.json()["due_date"] == later(20)
    # Declared, taken back, declared again: never verified.
    assert code(user.update(fid, "reopen")) == "client_fix.not_now"
    done = user.ok(fid, "done")
    assert done["status"] == "DECLARED_FIXED" and done["verified_at"] is None
    assert "client_fix_update" in kinds(db, rep.e.client_admin)
    assert "client_fix_ready" in kinds(db, rep.e.lead)
    assert user.ok(fid, "reopen")["status"] == "IN_PROGRESS"
    # A page opened before somebody else's change.
    r = cl.post(f"/{fid}/updates", version=1, kind="progress", body="From an old page.")
    assert r.status_code == 409
    # The history names every step.
    steps = [h["action"] for h in reversed(cl.get(fid)["history"])]
    assert steps == [
        "create", "update", "progress", "due_date", "date_accepted", "done", "reopen",
    ]  # fmt: skip


def test_no_client_request_verifies_or_changes_the_severity(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
) -> None:
    before = cl.all()["entries"]
    for eid in left:
        for field, value in (
            ("status", "VERIFIED"),
            ("severity", "low"),
            ("verified_at", "2026-01-01T00:00:00Z"),
        ):
            cl.edit(eid, **{field: value})
            cl.update(eid, "verified", **{field: value})
        for s in (rep.e.client_admin, rep.e.client_user):
            assert verify(s, rep.audit_id, eid, "FIXED").status_code == 404
            assert team_file(s, rep.audit_id, eid).status_code == 404
    assert cl.all()["entries"] == before


def test_files_are_scanned_and_limited_to_who_works(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    fid, vid = left
    user = Fixes(rep.e.client_user, rep.e.client.id)
    assert user.upload(fid).status_code == 403
    r = cl.upload(fid)
    assert r.status_code == 201, r.text
    f = r.json()
    assert (f["scan_status"], f["uploaded_side"]) == ("clean", "client")
    assert user.s.get(f"{cl.base}/{fid}/files/{f['id']}/download").content == PDF
    # Of another entry, or of nobody.
    assert cl.s.get(f"{cl.base}/{vid}/files/{f['id']}/download").status_code == 404
    bad = cl.upload(fid, INFECTED_PDF, "bad.pdf").json()
    assert bad["scan_status"] == "infected"
    r = cl.s.get(f"{cl.base}/{fid}/files/{bad['id']}/download")
    assert (r.status_code, code(r)) == (410, "document.infected")
    note = db.scalar(select(Notification).where(Notification.kind == "document_infected"))
    assert note is not None and note.link == f"/app/client-fixes/{fid}"
    assert note.user_id == rep.e.client_admin.user.id
    # The original team follows its own problem and reads the clean file.
    seen = next(x for x in team(rep.e.lead, rep.audit_id) if x["entry_id"] == fid)
    assert [(x["filename"], x["side"]) for x in seen["entry"]["files"]] == [
        ("proof.pdf", "client"),
        ("bad.pdf", "client"),
    ]
    url = f"/audits/{rep.audit_id}/client-fixes/{fid}/files/{f['id']}/download"
    assert rep.e.lead.get(url).content == PDF
    assert rep.e.client_admin.get(url).status_code == 404  # the client has its own route
    stranger = privileged(make_org(OrganizationKind.PROVIDER), Role.LEAD_AUDITOR)
    assert stranger.get(url).status_code == 404


# --------------------------------------------------------------------------- one truth


def test_the_entry_and_the_vulnerability_page_say_the_same(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
) -> None:
    _, vid = left
    page = f"/audits/{rep.audit_id}/vulnerabilities/{rep.match_id}"

    def both() -> tuple[str, str, str]:
        m = match_of(db, rep)
        r = db.scalar(select(Remediation).where(Remediation.match_id == m.id))
        assert r is not None
        db.refresh(r)
        return cl.get(vid)["status"], m.status.value, r.lifecycle_status.value

    # From the entry to the page.
    cl.edit(vid, plan="Upgrade to 2.4.58.", due_date=later(10))
    life = rep.e.lead.get(f"{page}/remediation/lifecycle").json()
    assert (life["measure"], life["due_date"]) == ("Upgrade to 2.4.58.", later(10))
    cl.ok(vid, "progress")
    assert both() == ("IN_PROGRESS", "REMEDIATION_IN_PROGRESS", "IN_PROGRESS")
    cl.ok(vid, "done")
    assert both() == ("DECLARED_FIXED", "READY_FOR_RETEST", "IMPLEMENTED")
    cl.ok(vid, "reopen")
    assert both() == ("IN_PROGRESS", "REMEDIATION_IN_PROGRESS", "IN_PROGRESS")
    # From the page to the entry.
    r = rep.e.client_admin.post(
        f"{page}/remediation/progress", json={"status": "DECLARED_FIXED", "note": "Upgraded."}
    )
    assert r.status_code == 200, r.text
    assert both() == ("DECLARED_FIXED", "READY_FOR_RETEST", "IMPLEMENTED")
    assert [u["body"] for u in cl.get(vid)["updates"]][-1] == "Upgraded."
    # Verified by a retest only, with proof newer than the audit.
    assert code(verify(rep.e.lead, rep.audit_id, vid, "FIXED")) == "client_fix.use_retest"
    retest = {"method": "document_review", "note": "Compared the versions."}
    r = rep.e.lead.post(f"{page}/retests", json={**retest, "result": "NOT_FIXED"})
    assert r.status_code == 201, r.text
    assert both() == ("OPEN", "REMEDIATION_REQUIRED", "REOPENED")
    r = rep.e.client_admin.post(
        f"{page}/remediation/plan", json={"measure": "Replace the server.", "due_date": later(5)}
    )
    assert r.status_code == 200, r.text
    e = cl.get(vid)
    assert (e["plan"], e["due_date"]) == ("Replace the server.", later(5))
    cl.ok(vid, "done")
    old = db.scalars(
        select(TechnicalEvidence.id).where(TechnicalEvidence.audit_id == uuid.UUID(rep.audit_id))
    ).first()
    body = {**retest, "result": "FIXED", "technical_evidence_id": str(old)}
    assert code(rep.e.lead.post(f"{page}/retests", json=body)) == "client_fix.evidence_older"
    doc = rep.e.client_admin.post(
        f"{page}/documents", files={"file": ("httpd.pdf", PDF, "application/pdf")}
    ).json()
    r = rep.e.lead.post(
        f"{page}/retests", json={**retest, "result": "FIXED", "document_ids": [doc["id"]]}
    )
    assert r.status_code == 201, r.text
    assert both() == ("VERIFIED", "RETESTED", "VERIFIED")
    results = [(v["result"], v["evidence"]) for v in cl.get(vid)["verifications"]]
    assert results == [("NOT_FIXED", 1), ("FIXED", 1)]
    assert code(cl.update(vid, "progress")) == "client_fix.verified"
    assert code(cl.edit(vid, plan="Again.")) == "client_fix.verified"


def twin_match(db: Session, rep: Rep) -> VulnerabilityMatch:  # noqa: F811
    """A second installation of the same product on the same asset."""
    from app.models import AssetSoftware

    m = match_of(db, rep)
    sw = db.get(AssetSoftware, m.software_id)
    assert sw is not None
    new_sw = AssetSoftware(
        **{
            c.key: getattr(sw, c.key)
            for c in AssetSoftware.__table__.columns
            if c.key not in ("id", "identity_key", "version")
        },
        version="2.4.50",
        **({"identity_key": uuid.uuid4().hex} if hasattr(sw, "identity_key") else {}),
    )
    db.add(new_sw)
    db.flush()
    n = VulnerabilityMatch(
        **{
            c.key: getattr(m, c.key)
            for c in VulnerabilityMatch.__table__.columns
            if c.key not in ("id", "software_id")
        },
        software_id=new_sw.id,
    )
    db.add(n)
    db.flush()
    r = db.scalar(select(Remediation).where(Remediation.match_id == m.id))
    assert r is not None
    db.add(
        Remediation(
            **{
                c.key: getattr(r, c.key)
                for c in Remediation.__table__.columns
                if c.key not in ("id", "match_id")
            },
            match_id=n.id,
        )
    )
    db.commit()
    return n


def test_two_installations_are_one_problem_fixed_only_together(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    db: Session,
) -> None:
    confirm_match(rep)
    twin = twin_match(db, rep)
    complete(db, rep.reviewer, rep.audit_id)
    e = cl.of("vulnerability")
    assert len(e["occurrences"]) == 2
    base = f"/audits/{rep.audit_id}/vulnerabilities"

    def declare(mid: Any) -> str:
        r = rep.e.client_admin.post(
            f"{base}/{mid}/remediation/progress",
            json={"status": "DECLARED_FIXED", "note": "Upgraded this one."},
        )
        assert r.status_code == 200, r.text
        return str(cl.get(e["id"])["status"])

    def fixed(mid: Any) -> str:
        doc = rep.e.client_admin.post(
            f"{base}/{mid}/documents", files={"file": ("v.pdf", PDF, "application/pdf")}
        ).json()
        r = rep.e.lead.post(
            f"{base}/{mid}/retests",
            json={
                "result": "FIXED",
                "method": "document_review",
                "note": "Compared the versions.",
                "document_ids": [doc["id"]],
            },
        )
        assert r.status_code == 201, r.text
        return str(cl.get(e["id"])["status"])

    assert declare(rep.match_id) == "IN_PROGRESS"
    assert declare(twin.id) == "DECLARED_FIXED"
    assert fixed(rep.match_id) == "DECLARED_FIXED"
    assert fixed(twin.id) == "VERIFIED"


# --------------------------------------------------------------------------- verification


def test_the_original_team_verifies_a_finding_with_its_own_evidence(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
) -> None:
    fid, _ = left
    cl.ok(fid, "done")
    client_file = cl.upload(fid).json()["id"]
    lead, aid = rep.e.lead, rep.audit_id
    assert code(verify(lead, aid, fid, "FIXED")) == "client_fix.evidence_required"
    # The client's own file is not the team's evidence.
    r = verify(lead, aid, fid, "FIXED", file_ids=[client_file])
    assert code(r) == "client_fix.unknown_evidence"
    # What the audit collected before its end showed the problem.
    old = db.scalars(select(TechnicalEvidence.id)).first()
    r = verify(lead, aid, fid, "FIXED", evidence_ids=[str(old)])
    assert code(r) == "client_fix.evidence_older"
    bad = team_file(lead, aid, fid, INFECTED_PDF).json()
    r = verify(lead, aid, fid, "FIXED", file_ids=[bad["id"]])
    assert code(r) == "client_fix.unusable_evidence"
    r = verify(lead, aid, fid, "NOT_VERIFIED")
    assert r.status_code == 201 and r.json()["entry"]["status"] == "DECLARED_FIXED"
    good = team_file(lead, aid, fid).json()
    r = verify(lead, aid, fid, "FIXED", file_ids=[good["id"]])
    assert r.status_code == 201, r.text
    assert r.json()["entry"]["status"] == "VERIFIED"
    e = cl.get(fid)
    assert e["status"] == "VERIFIED" and e["verified_at"]
    assert [v["result"] for v in e["verifications"]] == ["NOT_VERIFIED", "FIXED"]
    # The client sees the file, not which auditor uploaded it.
    mine = next(f for f in e["files"] if f["id"] == good["id"])
    assert mine["uploaded_by"] is None and mine["uploaded_side"] == "provider"
    assert cl.s.get(f"{cl.base}/{fid}/files/{good['id']}/download").content == PDF
    assert all(h["actor"] is None for h in e["history"] if h["actor_side"] == "provider")
    assert "client_fix_checked" in kinds(db, rep.e.client_admin)
    assert code(verify(lead, aid, fid, "FIXED")) == "client_fix.already_verified"
    # The audit itself is as it was.
    row = db.get(TechnicalFinding, uuid.UUID(rep.findings[FINDING]["id"]), populate_existing=True)
    assert row is not None and row.status == FindingStatus.CONFIRMED


def test_full_cycle_over_audits(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
) -> None:
    fid, vid = left
    cl.edit(fid, plan="Renew it.", owner_user_id=str(rep.e.client_user.user.id))
    cl.ok(fid, "done", body="Renewed on Monday.")
    second = next_audit(rep)
    assert team(rep.e.lead, second) == []
    assert share(cl, second, fid, vid).json() == {"count": 2}
    assert share(cl, second, fid).json() == {"count": 0}
    assert "client_fixes_shared" in kinds(db, rep.e.lead)
    x = next(x for x in team(rep.e.lead, second) if x["entry_id"] == fid)
    assert x["shared"] and x["share_status"] == "SHARED" and x["open"]
    assert x["entry"]["status"] == "DECLARED_FIXED" and x["entry"]["plan"] == "Renew it."
    assert x["entry"]["updates"][0]["body"] == "Renewed on Monday."
    assert x["entry"]["found"][0]["audit_reference"]  # the same firm
    # Evidence of this audit only, newer than the problem.
    first = db.scalars(select(TechnicalEvidence.id)).first()
    r = verify(rep.e.lead, second, fid, "FIXED", evidence_ids=[str(first)])
    assert code(r) == "client_fix.unknown_evidence"
    stale = evidence(db, rep, second, collected_at=utcnow() - timedelta(days=30))
    r = verify(rep.e.lead, second, fid, "FIXED", evidence_ids=[stale])
    assert code(r) == "client_fix.evidence_older"
    r = verify(rep.e.lead, second, fid, "FIXED", evidence_ids=[evidence(db, rep, second)])
    assert r.status_code == 201, r.text
    assert r.json()["share_status"] == "CHECKED"
    e = cl.get(fid)
    assert e["status"] == "VERIFIED"
    # Used: no longer withdrawable. The other one is.
    assert code(cl.post(f"/{fid}/shares/{e['shares'][0]['id']}/withdraw")) == (
        "client_fix.not_withdrawable"
    )
    left_open = rep.e.lead.get(f"/audits/{second}/client-fixes/before-completion").json()
    assert [u["entry_id"] for u in left_open["unverified"]] == [vid]
    complete(db, rep.reviewer, second)
    # Not checked: the entry stays as it was and says so.
    v = cl.get(vid)
    assert v["status"] == "OPEN" and v["shares"][0]["status"] == "UNUSED"
    # What the team saw is frozen; nothing new reaches it, files included.
    cl.ok(vid, "progress", body="Private to the client.")
    y = next(x for x in team(rep.e.lead, second) if x["entry_id"] == vid)
    assert not y["open"] and y["entry"]["updates"] == []
    assert code(verify(rep.e.lead, second, vid, "NOT_FIXED")) == "audit.closed"
    # A third audit finds it again: open, with its whole history.
    third = next_audit(rep)
    found_again(db, rep, third)
    complete(db, rep.reviewer, third)
    e = cl.get(fid)
    assert (e["status"], e["severity"], e["label"]) == ("OPEN", "critical", x["entry"]["label"])
    assert len(e["occurrences"]) == 2 and len(e["verifications"]) == 1
    assert e["plan"] == "Renew it." and e["owner"]["id"] == str(rep.e.client_user.user.id)
    assert next(h["action"] for h in e["history"]) == "found_again"
    # The first audit's team still knows only its own chapter.
    own = next(x for x in team(rep.e.lead, rep.audit_id) if x["entry_id"] == fid)
    assert own["entry"]["status"] == "DECLARED_FIXED" and own["entry"]["severity"] == "high"


def test_declared_fixed_after_the_audit_looked_stays_declared(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
) -> None:
    fid, _ = left
    second = next_audit(rep)
    found_again(db, rep, second, last_seen_at=utcnow() - timedelta(hours=1))
    cl.ok(fid, "done")
    complete(db, rep.reviewer, second)
    assert cl.get(fid)["status"] == "DECLARED_FIXED"


def test_withdrawn_entries_are_gone_for_the_team(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
) -> None:
    fid, _ = left
    second = next_audit(rep)
    share(cl, second, fid)
    sid = cl.get(fid)["shares"][0]["id"]
    assert cl.post(f"/{fid}/shares/{uuid.uuid4()}/withdraw").status_code == 404
    assert cl.post(f"/{fid}/shares/{sid}/withdraw").status_code == 200
    assert team(rep.e.lead, second) == []
    assert verify(rep.e.lead, second, fid, "NOT_FIXED").status_code == 404
    assert share(cl, second, fid).json() == {"count": 1}
    complete(db, rep.reviewer, second)
    assert code(share(cl, second, fid)) == "client_fix.audit_ended"
    assert share(cl, str(uuid.uuid4()), fid).status_code == 404
    third = next_audit(rep)
    assert code(share(cl, third, str(uuid.uuid4()))) == "client_fix.unknown"


# --------------------------------------------------------------------------- isolation


def test_two_audit_firms_see_only_what_the_client_shares(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    fid, vid = left
    rival, second = other_firm(rep, db, make_org, privileged)
    good = team_file(rep.e.lead, rep.audit_id, fid).json()
    verify(rep.e.lead, rep.audit_id, fid, "NOT_FIXED", note="Seen by the first firm.")
    assert team(rival.lead, second) == []
    assert verify(rival.lead, second, fid, "NOT_FIXED").status_code == 404
    assert rival.lead.get(f"{cl.base}/{fid}").status_code == 404
    assert rival.lead.get(f"/audits/{rep.audit_id}/client-fixes").status_code == 404

    share(cl, second, fid)
    (x,) = team(rival.lead, second)
    raw = str(x)
    reference = cl.get(fid)["occurrences"][0]["audit"]["reference"]
    # The rival learns that it was found and checked, not by whom, nor the notes and files.
    for hidden in (reference, "Seen by the first firm", "check.pdf", good["id"], "Rival"):
        assert hidden not in raw, hidden
    assert rep.e.provider.name not in raw
    assert x["entry"]["verifications"][0]["result"] == "NOT_FIXED"
    url = f"/audits/{second}/client-fixes/{fid}/files/{good['id']}/download"
    assert rival.lead.get(url).status_code == 404

    # The rival verifies it; the first firm is told nothing.
    before = team(rep.e.lead, rep.audit_id)
    told = kinds(db, rep.e.lead)
    r = verify(rival.lead, second, fid, "FIXED", evidence_ids=[evidence(db, rep, second)])
    assert r.status_code == 201, r.text
    assert cl.get(fid)["status"] == "VERIFIED"
    assert team(rep.e.lead, rep.audit_id) == before
    assert kinds(db, rep.e.lead) == told
    # Found again by the rival: one entry for the client, still nothing for the first firm.
    found_again(db, rep, second)
    complete(db, rival.auditor, second)
    assert cl.get(fid)["status"] == "OPEN" and len(cl.all()["entries"]) == 2
    cl.edit(fid, plan="Agreed with the second firm.")
    cl.ok(fid, "progress", body="Work for the second firm.")
    mine = next(x for x in team(rep.e.lead, rep.audit_id) if x["entry_id"] == fid)
    assert mine["entry"]["status"] == "OPEN" and mine["entry"]["plan"] is None
    assert "second firm" not in str(mine) and "Rival" not in str(mine)
    (theirs,) = team(rival.lead, second)
    assert theirs["entry"]["status"] == "IN_PROGRESS" and not theirs["shared"]
    assert vid not in str(team(rival.lead, second))


def test_other_people_get_404_or_403(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    fid, _ = left
    platform_admin = privileged(None, None, platform_admin=True)
    beta = make_org(OrganizationKind.CLIENT, name="Beta Client")
    other = privileged(beta, Role.CLIENT_ADMIN)
    paths = ["", "/record", f"/{fid}"]
    for p in paths:
        assert other.get(cl.base + p).status_code == 404
        assert rep.e.lead.get(cl.base + p).status_code == 404
        assert platform_admin.get(cl.base + p).status_code == 403
    theirs = Fixes(other, beta.id)
    assert theirs.all()["entries"] == []
    assert theirs.s.get(f"{theirs.base}/{fid}").status_code == 404
    assert theirs.post("/import", audit_id=rep.audit_id).status_code == 404
    assert share(theirs, rep.audit_id, fid).status_code == 404
    viewer = Fixes(privileged(rep.e.client, Role.VIEWER), rep.e.client.id)
    assert viewer.get(fid)["work"] is False
    assert viewer.update(fid, "progress").status_code == 403
    # Only a team member with the right to review verifies.
    read_only = privileged(rep.e.provider, Role.AUDITOR)
    r = verify(read_only, rep.audit_id, fid, "NOT_FIXED")
    assert r.status_code in (403, 404)


# --------------------------------------------------------------------------- known CVEs


def test_kev_tells_the_client_once_and_changes_nothing(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
) -> None:
    _, vid = left
    v = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == "CVE-2021-41773"))
    assert v is not None and v.kev_raw is not None
    entry = dict(v.kev_raw)
    # As if it had not been listed yet.
    v.kev_listed, v.kev_raw, v.cvss_base_score = False, None, v.cvss_base_score
    db.commit()
    before = cl.get(vid)
    assert before["kev"] is False
    run = feeds._start_run(db, FeedSource.CISA_KEV, SyncTrigger.MANUAL, "test", {}, None)
    for _ in range(2):
        feeds._upsert_kev(db, entry, "2026.01.01", utcnow(), run)
        db.commit()
    e = cl.get(vid)
    assert e["kev"] is True and e["kev_since"] == entry["dateAdded"]
    same = ("status", "severity", "due_date", "version")
    assert [e[k] for k in same] == [before[k] for k in same]
    assert [h["action"] for h in e["history"]].count("kev_listed") == 1
    notes = db.scalars(select(Notification).where(Notification.kind == "client_fix_kev")).all()
    assert {n.link for n in notes} == {f"/app/client-fixes/{vid}"}
    assert len(notes) == len({n.user_id for n in notes})
    # Nobody could act on a review flag in a completed audit.
    assert match_of(db, rep).needs_review is False
    # The score then and now.
    db.execute(update(Vulnerability).where(Vulnerability.id == v.id).values(cvss_base_score=9.9))
    db.commit()
    e = cl.get(vid)
    assert float(e["cvss_now"]) == 9.9 and float(e["occurrences"][0]["cvss_score"]) != 9.9


def test_acceptances_follow_the_entry_and_run_out(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    _, vid = left
    base = f"/audits/{rep.audit_id}/vulnerabilities"
    second_admin = privileged(rep.e.client, Role.CLIENT_ADMIN)

    def accept() -> str:
        r = rep.e.client_admin.post(
            f"{base}/{rep.match_id}/exceptions",
            json=exc_body(kind="risk_acceptance", compensating_controls=None),
        )
        assert r.status_code == 201, r.text
        assert cl.get(vid)["status"] == "OPEN"  # asked is not approved
        xid = str(r.json()["id"])
        r = second_admin.post(
            f"{base}/exceptions/{xid}/decision", json={"approve": True, "note": "Agreed for now."}
        )
        assert r.status_code == 200, r.text
        return xid

    xid = accept()
    e = cl.get(vid)
    assert (e["status"], e["accepted_until"]) == ("ACCEPTED", later(60))
    r = rep.e.client_admin.post(f"{base}/exceptions/{xid}/revoke", json={"note": "No longer."})
    assert r.status_code == 200, r.text
    assert cl.get(vid)["status"] == "OPEN"
    xid = accept()
    team_view = next(x for x in team(rep.e.lead, rep.audit_id) if x["entry_id"] == vid)
    assert team_view["entry"]["status"] == "ACCEPTED"
    # The periodic review leads to the entry.
    exception_maintenance(db, date.today() + timedelta(days=31))
    db.commit()
    note = db.scalar(select(Notification).where(Notification.kind == "vuln_exception_review_due"))
    assert note is not None and note.link == f"/app/client-fixes/{vid}"
    exception_maintenance(db, date.today() + timedelta(days=61))
    db.commit()
    e = cl.get(vid)
    assert e["status"] == "OPEN" and e["accepted_until"] is None
    assert e["history"][0]["action"] == "acceptance_ended"
    x = db.get(VulnerabilityException, uuid.UUID(xid), populate_existing=True)
    assert x is not None and x.status == "EXPIRED"
    notes = db.scalars(
        select(Notification).where(Notification.kind == "vuln_exception_expired")
    ).all()
    assert notes and {n.link for n in notes} == {f"/app/client-fixes/{vid}"}
    # Only the client can act now; the audit's lead is not told.
    assert rep.e.lead.user.id not in {n.user_id for n in notes}


# --------------------------------------------------------------------------- reminders


def test_reminders_reach_someone_who_can_act(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
) -> None:
    fid, vid = left
    owner = rep.e.client_user
    cl.edit(vid, due_date=later(60))
    cl.edit(fid, owner_user_id=str(owner.user.id), due_date=later(5))

    def sent(day: int) -> list[tuple[Any, str]]:
        before = set(db.scalars(select(Notification.id)))
        svc.remind(db, date.today() + timedelta(days=day))
        return sorted(
            (n.user_id, n.kind.value)
            for n in db.scalars(select(Notification))
            if n.id not in before
        )

    assert sent(0) == [(owner.user.id, "client_fix_due")]
    assert sent(0) == [] and sent(1) == []
    # Late: the administrators too.
    admins = {u.id for u in svc.managers(db, rep.e.client.id)}
    assert rep.e.client_admin.user.id in admins and owner.user.id not in admins
    assert {u for u, _ in sent(6)} == {owner.user.id, *admins}
    db.execute(
        update(Membership).where(Membership.user_id == owner.user.id).values(is_active=False)
    )
    db.commit()
    got = sent(7)
    assert got == sorted((u, "client_fix_owner_missing") for u in admins)
    assert cl.get(fid)["owner_active"] is False
    # The old reminder about the vulnerability no longer doubles this one.
    from app.services.operations import maintenance

    out = maintenance.run(db, utcnow() + timedelta(days=61))
    assert out["overdue"] == 0


def test_counters(rep: Rep, cl: Fixes, left: tuple[str, str], db: Session) -> None:  # noqa: F811
    fid, vid = left

    def c() -> dict[str, int]:
        rows = rep.e.client_admin.get("/dashboards/client").json()["counters"]
        return {x["key"]: x["value"] for x in rows}

    a = c()
    assert (a["client_fixes_open"], a["client_fixes_high"]) == (2, 2)
    assert (a["client_fixes_overdue"], a["client_fixes_declared"]) == (0, 0)
    assert a["open_remediations"] == 0  # counted once, in the list
    cl.ok(fid, "done")
    db.execute(
        update(ClientFix)
        .where(ClientFix.id == uuid.UUID(vid))
        .values(due_date=date.today() - timedelta(days=1))
    )
    db.commit()
    a = c()
    assert (a["client_fixes_overdue"], a["client_fixes_declared"]) == (1, 1)
    assert cl.get(vid)["overdue"] is True


# --------------------------------------------------------------------------- documents


def test_the_technical_report_has_the_earlier_problems(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
) -> None:
    fid, vid = left
    second = next_audit(rep)
    audit = db.get(Audit, uuid.UUID(second))
    assert audit is not None and svc.snapshot_section(db, audit, compliance=False) == []
    share(cl, second, fid, vid)
    cl.ok(fid, "progress", body="For the team only.")
    verify(rep.e.lead, second, fid, "NOT_FIXED", note="<b>Still</b> expired.")
    items = svc.snapshot_section(db, audit, compliance=False)
    assert {i["title"]: i["result"] for i in items}["CVE-2021-41773 — apache:http_server"] is None
    assert rtpl.CURRENT_TEMPLATE[rtpl.ReportKind.TECHNICAL] == ("technical", 3)
    assert "earlier_problems" not in rtpl.TEMPLATES[("technical", 2)].section_keys()
    fn = dict(rtpl.TEMPLATES[("technical", 3)].sections)["earlier_problems"]
    for lang, words in (
        ("ro", ("neremediată", "neverificată în acest audit", "ridicată")),
        ("en", ("not fixed", "not verified in this audit", "high")),
    ):
        for snap in ({"earlier_problems": items}, {}):
            ctx = rtpl.Context(
                {"audit": {"reference": "AUD-1", "title": "T"}, **snap},
                {"report_id": "x" * 8, "number": 1},
                {},
                {},
                lang,
                False,
            )
            html = render_html(rtpl.Document("t", "s", False, lang, "h", fn(ctx))).decode()
            assert all(w in html for w in words) is bool(snap)
            assert "<b>Still</b>" not in html and "For the team only" not in html
    # The same after the audit's end, whatever the client writes later.
    complete(db, rep.reviewer, second)
    cl.ok(vid, "done")
    assert svc.snapshot_section(db, audit, compliance=False) == items
    assert svc.snapshot_section(db, audit, compliance=True) == []  # Sprint 17: its own section


def test_the_list_as_a_record(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
) -> None:
    fid, _ = left
    cl.edit(fid, plan="<script>alert(1)</script>")
    cl.ok(fid, "done")
    for lang, words in (
        ("ro", ("Probleme de remediat", "declarată remediată, neverificată", "ridicată")),
        ("en", ("Problems to fix", "declared fixed, not verified", "high")),
    ):
        r = cl.s.get(f"{cl.base}/record?locale={lang}")
        assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
        assert all(w in r.text for w in words), r.text
        assert "<script>" not in r.text and "client_fix.record" not in r.text


def test_proof_is_kept_while_the_problem_is_open(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    fid, _ = left
    proof = uuid.UUID(cl.upload(fid).json()["id"])
    good = team_file(rep.e.lead, rep.audit_id, fid).json()
    admins = [privileged(rep.e.provider, Role.ORG_ADMIN) for _ in range(2)]
    base = f"/organizations/{rep.e.provider.id}/retention/policies"
    from app.core.retention import PERIODS

    periods = {k.value: example for k, (_, example) in PERIODS.items()}
    p = admins[0].post(base, json={"periods": periods, "note": "Examples"}).json()
    r = admins[1].post(f"{base}/{p['id']}/approve", json={"version": p["version"]})
    assert r.status_code == 200, r.text
    long_ago = utcnow() - timedelta(days=366 * 30)
    db.execute(update(Audit).values(status_changed_at=long_ago))
    db.execute(update(OperationFile).values(retain_until=long_ago))
    db.commit()

    def due(at: Any = None) -> bool:
        found = eligibility.candidates(
            db,
            rep.e.provider.id,
            at or utcnow(),
            only=(RetentionClass.OPERATION_FILE, proof),
        )
        return bool(found)

    assert not due()
    assert verify(rep.e.lead, rep.audit_id, fid, "FIXED", file_ids=[good["id"]]).status_code == 201
    assert not due()  # the period starts now
    assert due(utcnow() + timedelta(days=366 * 30))


# --------------------------------------------------------------------------- database


def test_the_database_guards_the_list(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
    make_org: Any,
) -> None:
    fid, vid = left
    cl.ok(fid, "progress")
    second = next_audit(rep)
    share(cl, second, fid, vid)
    sid = cl.get(fid)["shares"][0]["id"]
    cl.post(f"/{fid}/shares/{sid}/withdraw")
    verify(rep.e.lead, rep.audit_id, fid, "NOT_FIXED")
    beta = make_org(OrganizationKind.CLIENT, name="Beta Client")
    db.commit()
    refused = [
        "UPDATE client_fixes SET status = 'VERIFIED', verified_at = now() WHERE id = :e",
        "UPDATE client_fixes SET status = 'ACCEPTED', accepted_until = now() WHERE id = :v",
        "UPDATE client_fixes SET number = 9 WHERE id = :e",
        "UPDATE client_fixes SET identity = repeat('a', 64) WHERE id = :e",
        "UPDATE client_fixes SET organization_id = :o WHERE id = :e",
        "DELETE FROM client_fixes WHERE id = :e",
        "UPDATE client_fix_occurrences SET severity = 'low' WHERE client_fix_id = :e",
        "DELETE FROM client_fix_occurrences WHERE client_fix_id = :e",
        "UPDATE client_fix_verifications SET result = 'FIXED' WHERE client_fix_id = :e",
        "DELETE FROM client_fix_verifications WHERE client_fix_id = :e",
        "UPDATE client_fix_events SET note = 'x' WHERE client_fix_id = :e",
        "DELETE FROM client_fix_events WHERE client_fix_id = :e",
        "UPDATE client_fix_updates SET body = 'x' WHERE client_fix_id = :e",
        "DELETE FROM client_fix_updates WHERE client_fix_id = :e",
        "UPDATE client_fix_shares SET status = 'SHARED', ended_at = NULL WHERE client_fix_id = :e",
        "DELETE FROM client_fix_shares WHERE client_fix_id = :e",
        "TRUNCATE client_fix_updates",
        "TRUNCATE client_fix_occurrences",
    ]
    for stmt in refused:
        with pytest.raises(DBAPIError), db.begin_nested():
            db.execute(text(stmt), {"e": fid, "v": vid, "o": str(beta.id)})
    # Another client's organisation, or a finding of another audit: a foreign key.
    f = db.get(TechnicalFinding, uuid.UUID(rep.findings[FINDING]["id"]))
    assert f is not None
    for org, aid, finding in (
        (beta.id, uuid.UUID(second), None),
        (rep.e.client.id, uuid.UUID(second), f.id),
    ):
        with pytest.raises(DBAPIError), db.begin_nested():
            db.add(
                ClientFixOccurrence(
                    client_fix_id=uuid.UUID(fid),
                    organization_id=org,
                    audit_id=aid,
                    finding_id=finding or f.id,
                    left_as=FixStatus.OPEN,
                    concluded_at=utcnow(),
                    created_at=utcnow(),
                )
            )
            db.flush()
    # A verified entry is reopened only by an audit.
    good = team_file(rep.e.lead, rep.audit_id, fid).json()
    assert verify(rep.e.lead, rep.audit_id, fid, "FIXED", file_ids=[good["id"]]).status_code == 201
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(
            text("UPDATE client_fixes SET status = 'OPEN', verified_at = NULL WHERE id = :e"),
            {"e": fid},
        )
    # Removing a user account keeps the rows and forgets the name.
    owner = rep.e.client_user.user.id
    cl.edit(vid, owner_user_id=str(owner))
    db.expire_all()
    assert db.scalar(select(func.count()).select_from(ClientFixVerification)) == 2
    assert (db.scalar(select(func.count()).select_from(ClientFixEvent)) or 0) >= 6
    assert db.scalar(select(func.count()).select_from(ClientFixShare)) == 2
    assert db.get(User, owner) is not None


def test_actions_are_logged_without_texts(
    rep: Rep,  # noqa: F811
    cl: Fixes,
    left: tuple[str, str],
    db: Session,
) -> None:
    fid, _ = left
    cl.edit(fid, plan="Secret plan.")
    cl.ok(fid, "progress", body="Secret note.")
    verify(rep.e.lead, rep.audit_id, fid, "NOT_FIXED", note="Secret check.")
    rows = db.scalars(select(AuditEvent).where(AuditEvent.action.like("client_fix.%"))).all()
    assert {r.action for r in rows} >= {
        "client_fix.update", "client_fix.progress", "client_fix.verify",
    }  # fmt: skip
    assert "Secret" not in str([r.details for r in rows])


def test_the_vulnerability_of_a_status_unknown_to_the_list_is_left_out() -> None:
    from app.core.client_fixes import MATCH_FIXED, MATCH_TO_FIX

    out = set(VulnStatus) - set(MATCH_TO_FIX) - MATCH_FIXED
    assert out == {
        VulnStatus.DETECTED,
        VulnStatus.POTENTIAL_MATCH,
        VulnStatus.REQUIRES_REVIEW,
        VulnStatus.FALSE_POSITIVE,
    }
