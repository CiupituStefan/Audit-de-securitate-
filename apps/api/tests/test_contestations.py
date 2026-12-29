"""Sprint 11 — formal contestation of findings (R51): opening, evidence, response, the
independent reviewer's decision and its closed set of changes, report gate and section,
badges, dashboards, reminders, isolation, permissions and database rules.

Synthetic data only. Everything goes through the HTTP API except the maintenance job and
the database-level checks.
"""

from __future__ import annotations

from datetime import date, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.rbac import OrganizationKind, Role
from app.models import (
    AuditRisk,
    ComplianceAssessment,
    ContestationEvent,
    FindingContestation,
    Notification,
    OperationFile,
    Remediation,
    ReportVersion,
    RiskAssessment,
    RiskRating,
    TechnicalFinding,
    VulnerabilityException,
    VulnerabilityMatch,
)
from app.services.operations import maintenance
from app.services.reports import templates as rtpl
from app.services.reports import workflow as wf
from app.services.reports.render import render_html
from tests.conftest import API, LoggedIn, owner_role
from tests.test_audits import eng, privileged, transition  # noqa: F401
from tests.test_documents_av import INFECTED_PDF, PDF
from tests.test_library import new_doc, ready
from tests.test_reports import (  # noqa: F401
    Rep,
    _ctx,
    act,
    approved,
    cloud,
    decide_all,
    generate,
    new_report,
    rep,
    to_audit_review,
)
from tests.test_risks import new_methodology, publish

today = date.today  # at the time of use: a run may cross midnight
HOSTILE = "<script>alert(1)</script> The host sits behind a reverse proxy {{ 7*7 }}."
STATEMENT = "The service is reachable only from the management network."


def code(r: Any) -> str:
    return str(r.json()["error"]["code"])


class Cts:
    def __init__(self, rep: Rep) -> None:  # noqa: F811
        self.r = rep
        self.base = f"/audits/{rep.audit_id}/contestations"
        self.finding = str(rep.findings["tls.cert_expired"]["id"])

    def open(
        self,
        s: LoggedIn | None = None,
        *,
        kind: str = "finding",
        target: str | None = None,
        key: str | None = None,
        **body: Any,
    ) -> Any:
        s = s or self.r.e.client_admin
        return s.client.post(
            f"{API}{self.base}",
            json={
                "target_kind": kind,
                "target_id": target or (self.finding if kind == "finding" else self.r.match_id),
                "grounds": "severity",
                "statement": STATEMENT,
                **body,
            },
            headers={**s.headers(), **({"Idempotency-Key": key} if key else {})},
        )

    def opened(self, *a: Any, **kw: Any) -> dict[str, Any]:
        r = self.open(*a, **kw)
        assert r.status_code == 201, r.text
        return dict(r.json())

    def get(self, cid: str, s: LoggedIn | None = None) -> dict[str, Any]:
        r = (s or self.r.e.lead).get(f"{self.base}/{cid}")
        assert r.status_code == 200, r.text
        return dict(r.json())

    def act(self, s: LoggedIn, cid: str, action: str, **body: Any) -> Any:
        body.setdefault("version", self.get(cid)["version"])
        return s.post(f"{self.base}/{cid}/{action}", json=body)

    def respond(self, cid: str, **body: Any) -> dict[str, Any]:
        r = self.act(
            self.r.e.lead,
            cid,
            "respond",
            **{"response": "The certificate was served to every client we tried.", **body},
        )
        assert r.status_code == 200, r.text
        return dict(r.json())

    def decide(self, cid: str, outcome: str, change: Any = None, s: LoggedIn | None = None) -> Any:
        return self.act(
            s or self.r.reviewer,
            cid,
            "decide",
            outcome=outcome,
            note="Reviewed the evidence of both sides.",
            change=change,
        )


@pytest.fixture
def cts(rep: Rep) -> Cts:  # noqa: F811
    return Cts(rep)


def confirm_match(rep: Rep) -> None:  # noqa: F811
    """Confirmed by the lead, assessed, remediation required with priority P2."""
    base = f"/audits/{rep.audit_id}/vulnerabilities/{rep.match_id}"
    r = rep.e.lead.post(
        f"{base}/decision", json={"status": "CONFIRMED", "note": "Version verified on the host."}
    )
    assert r.status_code == 200, r.text
    assert rep.e.lead.post(f"{base}/assessments", json={}).status_code == 201
    r = rep.e.lead.post(
        f"{base}/remediation",
        json={
            "recommendation": "Upgrade the web server.",
            "priority": "P2",
            "due_date": str(today() + timedelta(days=30)),
            "justification": "Exposed service.",
        },
    )
    assert r.status_code == 201, r.text


def finding_row(db: Session, cts: Cts) -> TechnicalFinding:
    f = db.get(TechnicalFinding, cts.finding)
    assert f is not None
    db.refresh(f)
    return f


def world(db: Session) -> Any:
    """Everything a contestation must never change by itself."""
    db.expire_all()
    return (
        sorted((str(f.id), f.status, f.severity) for f in db.scalars(select(TechnicalFinding))),
        sorted(
            (str(m.id), m.status, m.needs_review) for m in db.scalars(select(VulnerabilityMatch))
        ),
        sorted(
            (str(r.id), r.priority, r.lifecycle_status) for r in db.scalars(select(Remediation))
        ),
        *(
            db.scalar(select(func.count()).select_from(t))
            for t in (
                RiskAssessment,
                VulnerabilityException,
                AuditRisk,
                RiskRating,
                ComplianceAssessment,
            )
        ),
    )


# --------------------------------------------------------------------------- full cycle


def test_full_cycle_lowers_the_severity_only_when_upheld(cts: Cts, db: Session) -> None:
    e = cts.r.e
    before = world(db)
    c = cts.opened(statement=HOSTILE, proposed_outcome="Medium at most.")
    cid = c["id"]
    assert c["label"] == "CTS-001" and c["status"] == "OPEN"
    assert c["response_due_on"] == str(today() + timedelta(days=10))
    assert c["statement"] == HOSTILE  # stored as text, escaped where it is shown
    # Evidence: a scanned upload and a library version (then shared with the audit).
    r = e.client_admin.post(
        f"{cts.base}/{cid}/files", files={"file": ("diagram.pdf", PDF, "application/pdf")}
    )
    assert r.status_code == 201 and r.json()["scan_status"] == "clean", r.text
    fid = r.json()["id"]
    d = ready(e.client_admin, e.client.id)
    vid = d["versions"][0]["id"]
    r = e.client_admin.post(f"{cts.base}/{cid}/documents", json={"library_version_id": vid})
    assert r.status_code == 201, r.text
    assert r.json()["documents"][0]["reference"] == "DOC-001"
    r = e.client_admin.post(f"{cts.base}/{cid}/documents", json={"library_version_id": vid})
    assert r.status_code == 409 and code(r) == "contestation.document_exists"
    shares = e.lead.get(f"/audits/{cts.r.audit_id}/documents").json()
    assert [s["origin"] for s in shares] == ["contestation"]
    assert e.lead.get(f"{cts.base}/{cid}/files/{fid}/download").content == PDF
    # Opening and adding evidence changed nothing.
    assert world(db) == before
    # The badge.
    f = next(
        x
        for x in e.lead.get(f"/audits/{cts.r.audit_id}/technical/findings").json()
        if x["id"] == cts.finding
    )
    assert f["contestation_label"] == "CTS-001" and f["contestation_id"] == cid
    # No decision before the response.
    r = cts.decide(cid, "DISMISSED")
    assert r.status_code == 409 and code(r) == "contestation.invalid_status"
    # More evidence can be asked for once; the client's reply restarts the deadline.
    r = cts.act(e.lead, cid, "request-info", note="Send the firewall export, please.")
    assert r.status_code == 200 and r.json()["status"] == "MORE_INFO", r.text
    r = cts.act(e.client_admin, cid, "reply", note="Attached as the second file.")
    assert r.status_code == 200 and r.json()["status"] == "OPEN"
    r = cts.act(e.lead, cid, "request-info", note="And another export, please.")
    assert r.status_code == 409 and code(r) == "contestation.info_already_requested"
    detail = cts.respond(cid, internal_note="INTERNAL-RESPONSE-NOTE")
    assert detail["status"] == "RESPONDED"
    assert detail["decision_due_on"] == str(today() + timedelta(days=5))
    assert world(db) == before
    # Evidence is closed once the team responded.
    r = e.client_admin.post(
        f"{cts.base}/{cid}/files", files={"file": ("late.pdf", PDF, "application/pdf")}
    )
    assert r.status_code == 409
    # Only an independent reviewer decides.
    r = cts.decide(cid, "DISMISSED", s=e.lead)
    assert r.status_code == 403
    r = cts.decide(cid, "UPHELD")
    assert r.status_code == 422 and code(r) == "contestation.change_required"
    r = cts.decide(cid, "DISMISSED", {"kind": "severity", "severity": "low"})
    assert r.status_code == 422 and code(r) == "contestation.change_forbidden"
    severity = finding_row(db, cts).severity.value
    r = cts.decide(cid, "UPHELD", {"kind": "severity", "severity": severity})
    assert r.status_code == 422 and code(r) == "contestation.not_lower"
    r = cts.decide(cid, "UPHELD", {"kind": "priority", "priority": "P4"})
    assert r.status_code == 422 and code(r) == "contestation.change_not_applicable"
    assert world(db) == before
    r = cts.act(
        cts.r.reviewer,
        cid,
        "decide",
        outcome="PARTIALLY_UPHELD",
        note="The exposure is limited to one network.",
        internal_note="INTERNAL-DECISION-NOTE",
        change={"kind": "severity", "severity": "low"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["change"] == {"kind": "severity", "from": severity, "to": "low"}
    row = finding_row(db, cts)
    assert row.severity.value == "low" and row.status.value == "CONFIRMED"
    assert row.reviewed_by_user_id == e.lead.user.id  # the confirmer stays
    # Only the severity of that finding changed.
    after = world(db)
    assert after[1:] == before[1:]
    assert [x for x in after[0] if x[0] != cts.finding] == [
        x for x in before[0] if x[0] != cts.finding
    ]
    # The client reads both positions, never internal notes or team names.
    seen = e.client_admin.get(f"{cts.base}/{cid}")
    body = seen.json()
    assert body["response"] and body["decision_note"]
    assert "INTERNAL" not in seen.text
    assert body["responded_by"] is None and body["decided_by"] is None
    for person in (e.lead, cts.r.reviewer):
        assert person.user.email not in seen.text and str(person.user.id) not in seen.text
    assert {h["action"] for h in body["history"]} >= {
        "opened",
        "evidence_added",
        "info_requested",
        "info_supplied",
        "responded",
        "decided",
    }
    assert all(h["actor"] is None for h in body["history"] if h["actor_side"] == "provider")
    assert "INTERNAL-RESPONSE-NOTE" in e.lead.get(f"{cts.base}/{cid}").text
    # Final: no second decision, no withdrawal, no new contestation of the same item.
    r = cts.decide(cid, "DISMISSED")
    assert r.status_code == 409
    assert cts.act(e.client_admin, cid, "withdraw", note="Changed our mind.").status_code == 409
    r = cts.open()
    assert r.status_code == 409 and code(r) == "contestation.already_decided"


def test_dismissed_and_withdrawn_change_nothing(cts: Cts, db: Session) -> None:
    e = cts.r.e
    before = world(db)
    c = cts.opened()
    r = cts.open()  # one open contestation per item
    assert r.status_code == 409 and code(r) == "contestation.already_open"
    r = cts.act(e.client_admin, c["id"], "withdraw", note="no")
    assert r.status_code == 422 and code(r) == "contestation.text_too_short"
    r = cts.act(e.client_admin, c["id"], "withdraw", note="We accept the finding.")
    assert r.status_code == 200 and r.json()["status"] == "WITHDRAWN"
    c2 = cts.opened()  # withdrawn is not decided: allowed again
    assert c2["label"] == "CTS-002"
    cts.respond(c2["id"])
    assert cts.decide(c2["id"], "DISMISSED").status_code == 200
    assert world(db) == before


def test_upheld_false_positive_even_under_remediation(cts: Cts, db: Session) -> None:
    """Remediation continues during a contestation; upholding it still removes the item."""
    rp, e = cts.r, cts.r.e
    url = f"/audits/{rp.audit_id}/technical/findings/{cts.finding}/review"
    c = cts.opened(grounds="false_positive")
    assert e.lead.post(url, json={"status": "REMEDIATION_IN_PROGRESS"}).status_code == 200
    # The ordinary review still cannot reject it at this stage.
    r = e.lead.post(url, json={"status": "REJECTED", "note": "Not a finding."})
    assert r.status_code == 409
    cts.respond(c["id"])
    r = cts.decide(c["id"], "UPHELD", {"kind": "out_of_scope"})
    assert r.status_code == 200, r.text
    assert r.json()["change"] == {
        "kind": "out_of_scope",
        "from": "REMEDIATION_IN_PROGRESS",
        "to": "REJECTED",
    }
    row = finding_row(db, cts)
    assert row.status.value == "REJECTED" and (row.review_note or "").startswith("[CTS-001] ")
    # The client no longer sees the finding, but keeps the contestation and its outcome.
    seen = cts.get(c["id"], e.client_admin)
    assert seen["status"] == "UPHELD" and seen["current_status"] is None
    ids = [f["id"] for f in e.client_admin.get(f"/audits/{rp.audit_id}/technical/findings").json()]
    assert cts.finding not in ids


def test_vulnerability_priority_exception_and_rejection(
    cts: Cts,
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    rp, e = cts.r, cts.r.e
    # Not confirmed yet: the client does not even see it.
    r = cts.open(kind="vulnerability")
    assert r.status_code == 404
    confirm_match(rp)
    detail_url = f"/audits/{rp.audit_id}/vulnerabilities/{rp.match_id}"
    assert e.client_admin.get(detail_url).json()["can_contest"] is True
    assert e.lead.get(detail_url).json()["can_contest"] is False
    scores = db.scalar(select(func.count()).select_from(RiskAssessment))

    c = cts.opened(kind="vulnerability")
    cts.respond(c["id"])
    r = cts.decide(c["id"], "UPHELD", {"kind": "priority", "priority": "P1"})
    assert r.status_code == 422 and code(r) == "contestation.not_lower"
    r = cts.decide(c["id"], "UPHELD", {"kind": "priority", "priority": "P4"})
    assert r.status_code == 200 and r.json()["current_level"] == "P4", r.text
    detail = e.lead.get(detail_url).json()
    assert detail["status"] == "REMEDIATION_REQUIRED"
    assert detail["remediation"]["priority"] == "P4"
    assert any(ev["kind"] == "priority_changed" for ev in detail["events"])
    # The calculated risk was not recomputed or edited.
    assert db.scalar(select(func.count()).select_from(RiskAssessment)) == scores

    # The team reviews the item again, so it can be contested again: this time the
    # reviewer accepts a compensating control, as a request the client side approves.
    match = db.get(VulnerabilityMatch, rp.match_id)
    assert match is not None and match.decided_at is not None
    match.decided_at = match.decided_at + timedelta(days=1)
    db.flush()
    c = cts.opened(kind="vulnerability", grounds="compensating_control")
    cts.respond(c["id"])
    change: dict[str, Any] = {
        "kind": "exception",
        "exception": {
            "compensating_controls": "Web application firewall in blocking mode.",
            "responsible_name": "Security officer",
            "starts_on": str(today()),
            "expires_on": str(today() + timedelta(days=400)),
        },
    }
    r = cts.decide(c["id"], "UPHELD", change)
    assert r.status_code == 422 and code(r) == "vuln.exception_too_long"
    assert cts.get(c["id"])["status"] == "RESPONDED"  # nothing half applied
    change["exception"]["expires_on"] = str(today() + timedelta(days=90))
    r = cts.decide(c["id"], "UPHELD", change)
    assert r.status_code == 200, r.text
    exc = db.scalar(select(VulnerabilityException))
    assert exc is not None and exc.status.value == "PENDING"
    assert exc.kind.value == "compensating_control"
    assert r.json()["change"]["exception_id"] == str(exc.id)

    # A match under remediation can be rejected only by an upheld contestation.
    match.decided_at = match.decided_at + timedelta(days=1)
    db.flush()
    r = e.lead.post(f"{detail_url}/decision", json={"status": "FALSE_POSITIVE", "note": "No."})
    assert r.status_code == 409
    c = cts.opened(kind="vulnerability", grounds="false_positive")
    cts.respond(c["id"])
    assert cts.decide(c["id"], "UPHELD", {"kind": "false_positive"}).status_code == 200
    db.refresh(match)
    assert match.status.value == "FALSE_POSITIVE"
    assert e.client_admin.get(detail_url).status_code == 404
    # Nothing left to remediate: no overdue reminder.
    rem = db.scalar(select(Remediation).where(Remediation.match_id == match.id))
    assert rem is not None
    rem.due_date = today() - timedelta(days=1)
    db.flush()
    assert maintenance.run(db)["overdue"] == 0


# --------------------------------------------------------------------------- access


def test_who_may_contest_isolation_and_team_gating(
    cts: Cts,
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    rp, e = cts.r, cts.r.e
    confirm_match(rp)
    # A client user may not, unless they own the item's remediation.
    r = cts.open(e.client_user, kind="vulnerability")
    assert r.status_code == 403
    assert cts.open(e.lead).status_code == 403
    rem = db.scalar(select(Remediation).where(Remediation.match_id == rp.match_id))
    assert rem is not None
    rem.owner_user_id = e.client_user.user.id
    db.flush()
    url = f"/audits/{rp.audit_id}/vulnerabilities/{rp.match_id}"
    assert e.client_user.get(url).json()["can_contest"] is True
    c = cts.opened(e.client_user, kind="vulnerability")
    assert cts.open(e.client_user).status_code == 403  # a finding: administrators only
    assert "withdraw" in cts.get(c["id"], e.client_user)["allowed_actions"]
    assert cts.get(c["id"])["allowed_actions"] == ["respond", "request_info", "extend"]
    # The client side has no provider action, and the reverse.
    assert (
        cts.act(e.client_admin, c["id"], "respond", response="Long enough text.").status_code == 403
    )
    assert cts.act(e.lead, c["id"], "withdraw", note="Not ours to withdraw.").status_code == 403
    # Outside the team (and the reviewer role) nobody responds.
    outsider_auditor = privileged(e.provider, Role.AUDITOR)
    for s in (outsider_auditor, rp.reviewer):
        r = cts.act(s, c["id"], "respond", response="Long enough text.")
        assert r.status_code == 403
    # Other tenants get 404 everywhere.
    foreign = [
        privileged(make_org(OrganizationKind.PROVIDER, name="Other firm"), Role.LEAD_AUDITOR),
        privileged(make_org(OrganizationKind.CLIENT, name="Other client"), Role.CLIENT_ADMIN),
    ]
    for s in foreign:
        assert s.get(cts.base).status_code == 404
        assert s.get(f"{cts.base}/{c['id']}").status_code == 404
        assert cts.open(s).status_code == 404
        r = s.post(f"{cts.base}/{c['id']}/withdraw", json={"version": 1, "note": "Hello there."})
        assert r.status_code == 404
    # An unknown item, a rejected finding, and an item of the wrong kind: 404.
    rejected = str(rp.findings["tls.sha1_signature"]["id"])
    for kind, target in (("finding", rejected), ("finding", rp.match_id)):
        assert cts.open(kind=kind, target=target).status_code == 404


def test_four_eyes_covers_the_confirmer_even_after_later_reviews(
    cts: Cts,
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    """The reviewer confirmed the finding earlier, then someone else reviewed it again:
    ``reviewed_by`` moved on, the audit log still names the confirmer."""
    rp, e = cts.r, cts.r.e
    url = f"/audits/{rp.audit_id}/technical/findings"
    other = privileged(e.provider, Role.AUDITOR)
    r = e.lead.post(
        f"/audits/{rp.audit_id}/team", json={"user_id": str(other.user.id), "role": "auditor"}
    )
    assert r.status_code == 201, r.text
    member = next(m["id"] for m in r.json() if m["user"]["id"] == str(other.user.id))
    r = e.lead.post(f"{url}/{cts.finding}/review", json={"status": "REJECTED", "note": "Redo."})
    assert r.status_code == 200
    r = e.lead.post(f"{url}/{cts.finding}/review", json={"status": "NEEDS_REVIEW"})
    assert r.status_code == 200
    r = other.post(f"{url}/{cts.finding}/review", json={"status": "CONFIRMED", "note": "Seen."})
    assert r.status_code == 200, r.text
    r = e.lead.post(f"{url}/{cts.finding}/review", json={"status": "REMEDIATION_IN_PROGRESS"})
    assert r.status_code == 200
    c = cts.opened()
    cts.respond(c["id"])
    # The confirmer becomes a reviewer of the team: still not allowed to decide.
    r = e.lead.client.delete(f"{API}/audits/{rp.audit_id}/team/{member}", headers=e.lead.headers())
    assert r.status_code == 204
    r = e.lead.post(
        f"/audits/{rp.audit_id}/team", json={"user_id": str(other.user.id), "role": "reviewer"}
    )
    assert r.status_code == 201, r.text
    assert "decide" not in cts.get(c["id"], other)["allowed_actions"]
    r = cts.decide(c["id"], "DISMISSED", s=other)
    assert r.status_code == 403 and code(r) == "contestation.four_eyes"
    counters = {x["key"]: x["value"] for x in other.get("/dashboards/reviewer").json()["counters"]}
    assert counters["contestations_to_decide"] == 0
    assert "decide" in cts.get(c["id"], rp.reviewer)["allowed_actions"]
    assert cts.decide(c["id"], "DISMISSED").status_code == 200


def test_versions_idempotency_validation_and_evidence_rules(
    cts: Cts,
    db: Session,
    monkeypatch: Any,
) -> None:
    e = cts.r.e
    r = cts.open(statement="Too short.")
    assert r.status_code == 422 and code(r) == "contestation.text_too_short"
    r = cts.open(statement="x" * 4001)
    assert r.status_code == 422 and code(r) == "contestation.text_too_long"
    c = cts.opened(key="contest-0001")
    r = cts.open(key="contest-0001")
    assert r.status_code == 200 and r.json()["id"] == c["id"]
    assert db.scalar(select(func.count()).select_from(FindingContestation)) == 1
    r = cts.act(e.lead, c["id"], "respond", response="Long enough text.", version=99)
    assert r.status_code == 409 and code(r) == "operations.stale_version"
    # An infected file is kept out; the contestation goes on.
    r = e.client_admin.post(
        f"{cts.base}/{c['id']}/files",
        files={"file": ("bad.pdf", INFECTED_PDF, "application/pdf")},
    )
    assert r.status_code == 201 and r.json()["scan_status"] == "infected"
    r = e.lead.get(f"{cts.base}/{c['id']}/files/{r.json()['id']}/download")
    assert r.status_code == 410
    r = e.lead.post(
        f"{cts.base}/{c['id']}/files", files={"file": ("x.pdf", PDF, "application/pdf")}
    )
    assert r.status_code == 403
    # Restricted documents keep the library's own rule: shared and approved first.
    d = ready(e.client_admin, e.client.id, title="Network keys", classification="restricted")
    r = e.client_admin.post(
        f"{cts.base}/{c['id']}/documents", json={"library_version_id": d["versions"][0]["id"]}
    )
    assert r.status_code == 409 and code(r) == "library.restricted_needs_share"
    draft = new_doc(e.client_admin, e.client.id, title="Draft")
    r = e.client_admin.post(
        f"{cts.base}/{c['id']}/documents", json={"library_version_id": draft["id"]}
    )
    assert r.status_code == 404
    monkeypatch.setattr("app.services.contestations.MAX_FILES", 1)
    r = e.client_admin.post(
        f"{cts.base}/{c['id']}/files", files={"file": ("y.pdf", PDF, "application/pdf")}
    )
    assert r.status_code == 422 and code(r) == "contestation.too_many_files"
    assert db.scalar(select(func.count()).select_from(OperationFile)) == 1
    # A change carries exactly what its kind needs.
    cts.respond(c["id"])
    for change in (
        {"kind": "severity"},
        {"kind": "false_positive", "severity": "low"},
        {"kind": "delete"},
    ):
        assert cts.decide(c["id"], "UPHELD", change).status_code == 422


# --------------------------------------------------------------------------- deadlines


def test_deadlines_extension_reminders_and_dashboards(cts: Cts, db: Session) -> None:
    e = cts.r.e

    def counters(s: LoggedIn, kind: str) -> dict[str, int]:
        body = s.get(f"/dashboards/{kind}").json()
        assert "contested_means_needs_review" not in body["limitations"]
        return {x["key"]: x["value"] for x in body["counters"]}

    c = cts.opened()
    cid = c["id"]
    assert counters(e.lead, "lead")["contestations_to_answer"] == 1
    assert counters(e.client_admin, "client")["open_contestations"] == 1
    assert counters(e.client_user, "client")["open_contestations"] == 0
    assert maintenance.run(db)["contestation_reminders"] == 0
    # Only the lead extends, once, within the limit.
    until = str(today() + timedelta(days=20))
    note = "The client sent a large export."
    body = {"stage": "response", "until": until, "note": note}
    assert cts.act(cts.r.reviewer, cid, "extend", **body).status_code == 403
    r = cts.act(e.lead, cid, "extend", **{**body, "until": str(today() + timedelta(days=90))})
    assert r.status_code == 422 and code(r) == "contestation.invalid_extension"
    r = cts.act(e.lead, cid, "extend", **{**body, "stage": "decision"})
    assert r.status_code == 409
    r = cts.act(e.lead, cid, "extend", **body)
    assert r.status_code == 200 and r.json()["response_due_on"] == until, r.text
    r = cts.act(e.lead, cid, "extend", **{**body, "until": str(today() + timedelta(days=25))})
    assert r.status_code == 409 and code(r) == "contestation.already_extended"

    def kinds(user: LoggedIn) -> list[str]:
        return [
            n.kind.value
            for n in db.scalars(select(Notification).where(Notification.user_id == user.user.id))
        ]

    row = db.get(FindingContestation, cid)
    assert row is not None
    db.refresh(row)
    row.response_due_on = today() + timedelta(days=1)
    db.flush()
    assert maintenance.run(db)["contestation_reminders"] == 1
    assert maintenance.run(db)["contestation_reminders"] == 0  # once per date
    assert kinds(e.lead).count("contestation_due") == 1
    row.response_due_on = today() - timedelta(days=1)
    db.flush()
    assert maintenance.run(db)["contestation_reminders"] == 1
    assert kinds(e.lead).count("contestation_overdue") == 1
    assert counters(e.lead, "lead")["contestations_overdue"] == 1
    assert cts.get(cid)["status"] == "OPEN"  # nothing happens by itself
    cts.respond(cid)
    db.refresh(row)
    row.decision_due_on = today()
    db.flush()
    assert counters(cts.r.reviewer, "reviewer")["contestations_to_decide"] == 1
    assert maintenance.run(db)["contestation_reminders"] == 1
    assert "contestation_due" in kinds(cts.r.reviewer)
    assert "contestation_opened" in kinds(e.lead)
    assert "contestation_responded" in kinds(e.client_admin)
    assert cts.decide(cid, "DISMISSED").status_code == 200
    assert "contestation_decided" in kinds(e.client_admin)
    assert maintenance.run(db)["contestation_reminders"] == 0


# --------------------------------------------------------------------------- report


def test_report_gate_section_and_closed_window(cts: Cts, db: Session) -> None:
    rp, e = cts.r, cts.r.e
    c = cts.opened(statement=HOSTILE)
    rid = new_report(rp)
    v = generate(rp, rid)
    vid = v["id"]
    # Version 3 (Sprint 16) added the problems shared from earlier audits.
    assert v["template_version"] == 3
    assert act(rp, e.lead, rid, vid, "submit").status_code == 200
    decide_all(rp, rid, vid)
    assert act(rp, e.lead, rid, vid, "complete_review").status_code == 200
    to_audit_review(rp)
    r = act(rp, rp.reviewer, rid, vid, "approve", "Reviewed independently.")
    assert r.status_code == 409 and code(r) == "report.contestations_open"
    # Nor can the audit be completed: nobody could decide afterwards.
    r = transition(rp.reviewer, rp.audit_id, "COMPLETED")
    assert r.status_code == 409 and code(r) == "audit.precondition.contestations_open"
    cts.respond(c["id"], internal_note="INTERNAL-NOTE")
    r = cts.decide(c["id"], "UPHELD", {"kind": "severity", "severity": "low"})
    assert r.status_code == 200, r.text
    # The frozen version still shows the old severity: a new version is needed.
    r = act(rp, rp.reviewer, rid, vid, "approve", "Reviewed independently.")
    assert r.status_code == 409 and code(r) == "report.contestations_newer"
    _, done = approved(rp, rid, reason="Contestation decided.")
    assert done["status"] == "APPROVED"
    # The report is final: its findings can no longer be contested.
    r = cts.open(kind="finding")
    assert r.status_code == 409 and code(r) == "contestation.report_final"

    row = db.get(ReportVersion, done["id"])
    assert row is not None
    data = wf.snapshot_of(row)
    item = data["contestations"][0]
    assert item["reference"] == "CTS-001" and item["status"] == "UPHELD"
    assert "INTERNAL" not in row.snapshot
    assert e.lead.user.email not in str(data["contestations"])
    for lang in ("ro", "en"):
        for key in (("technical", 2), ("technical", 3), ("executive", 2)):
            template = rtpl.TEMPLATES[key]
            doc = rtpl.build(template, _ctx(data, lang, True), template.section_keys())
            html = render_html(doc).decode()
            assert "<script>alert(1)" not in html
            if key[0] == "technical":
                assert "&lt;script&gt;alert(1)" in html and "{{ 7*7 }}" in html
            else:  # the executive summary has only the number
                assert "alert(1)" not in html


def test_old_template_versions_are_frozen() -> None:
    for key in (("technical", 1), ("executive", 1)):
        assert "contestations" not in rtpl.TEMPLATES[key].section_keys()


def test_contested_source_is_a_badge_on_the_risk(cts: Cts, db: Session) -> None:
    rp, e = cts.r, cts.r.e
    version = publish(e.lead, new_methodology(e.lead, e.provider.id))
    r = e.lead.post(
        f"/audits/{rp.audit_id}/risk-register", json={"methodology_version_id": version["id"]}
    )
    assert r.status_code == 201, r.text
    r = e.lead.post(f"/audits/{rp.audit_id}/risks", json={"title": "Expired certificate"})
    risk = r.json()["id"]
    r = e.lead.post(
        f"/audits/{rp.audit_id}/risks/{risk}/sources",
        json={"kind": "finding", "source_id": cts.finding},
    )
    assert r.status_code == 200 and r.json()["sources"][0]["contested"] is False, r.text
    before = r.json()
    c = cts.opened()
    now = e.lead.get(f"/audits/{rp.audit_id}/risks/{risk}").json()
    assert now["sources"][0]["contested"] is True
    now["sources"][0]["contested"] = False
    assert now == before  # nothing else moved
    cts.act(e.client_admin, c["id"], "withdraw", note="We accept the finding.")
    now = e.lead.get(f"/audits/{rp.audit_id}/risks/{risk}").json()
    assert now["sources"][0]["contested"] is False


# --------------------------------------------------------------------------- database


def _refused(db: Session, statement: str, **params: Any) -> None:
    with owner_role(db), pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text(statement), params)


def test_database_rules(cts: Cts, db: Session) -> None:
    c = cts.opened()
    row = {"c": c["id"]}
    _refused(db, "UPDATE finding_contestations SET statement = 'edited' WHERE id = :c", **row)
    _refused(db, "UPDATE finding_contestations SET grounds = 'other' WHERE id = :c", **row)
    _refused(db, "DELETE FROM finding_contestations WHERE id = :c", **row)
    # A decision needs a reason, and a change only when upheld.
    _refused(db, "UPDATE finding_contestations SET status = 'DISMISSED' WHERE id = :c", **row)
    cts.respond(c["id"])
    _refused(db, "UPDATE finding_contestations SET response = 'edited' WHERE id = :c", **row)
    # Four eyes hold in the database for the confirmer, the responder and the author.
    for user in (cts.r.e.lead.user.id, cts.r.e.client_admin.user.id):
        _refused(
            db,
            "UPDATE finding_contestations SET status = 'DISMISSED', decision_note = 'x',"
            " decided_at = now(), decided_by_user_id = :u WHERE id = :c",
            u=user,
            **row,
        )
    assert cts.decide(c["id"], "DISMISSED").status_code == 200
    _refused(db, "UPDATE finding_contestations SET status = 'OPEN' WHERE id = :c", **row)
    _refused(db, "UPDATE finding_contestations SET decision_note = 'y' WHERE id = :c", **row)
    event = db.scalar(select(ContestationEvent.id).limit(1))
    _refused(db, "UPDATE contestation_events SET note = 'edited' WHERE id = :e", e=event)
    _refused(db, "DELETE FROM contestation_events WHERE id = :e", e=event)
    _refused(db, "TRUNCATE contestation_events")
