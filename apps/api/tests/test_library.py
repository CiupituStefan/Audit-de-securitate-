"""Sprint 10 — client document library: documents and immutable scanned versions,
sharing frozen at share time, four eyes for restricted documents, revocation, reuse in
requests and questionnaires, team reviews and links that never decide, isolation, report
section, dashboards and reminders.

Synthetic data only. Everything goes through the HTTP API except the maintenance job and
the database-level checks.
"""

from __future__ import annotations

import hashlib
from datetime import date, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.rbac import OrganizationKind, Role
from app.models import (
    Audit,
    AuditEvent,
    AuditRisk,
    ComplianceAssessment,
    LibraryDocumentVersion,
    LibraryEvent,
    Notification,
    OperationFile,
)
from app.services.library import engagement as lib_eng
from app.services.operations import maintenance
from app.services.reports import templates as rtpl
from app.services.reports.render import render_html
from tests.conftest import LoggedIn
from tests.test_audits import Engagement, create_audit, eng, privileged  # noqa: F401
from tests.test_documents_av import INFECTED_PDF, PDF
from tests.test_questionnaires import new_template
from tests.test_questionnaires import publish as publish_template
from tests.test_risks import new_methodology
from tests.test_risks import publish as publish_methodology

today = date.today  # at the time of use: a run may cross midnight


def code(r: Any) -> str:
    return str(r.json()["error"]["code"])


def new_doc(s: LoggedIn, org_id: Any, **body: Any) -> dict[str, Any]:
    r = s.post(
        f"/organizations/{org_id}/library/documents",
        json={
            "title": "Access control policy",
            "doc_type": "policy",
            "classification": "internal",
            **body,
        },
    )
    assert r.status_code == 201, r.text
    return dict(r.json())


def upload(s: LoggedIn, doc_id: str, data: bytes = PDF, name: str = "policy.pdf") -> Any:
    return s.post(
        f"/library/documents/{doc_id}/versions",
        files={"file": (name, data, "application/pdf")},
        data={"note": "Approved by the board"},
    )


def doc(s: LoggedIn, doc_id: str) -> dict[str, Any]:
    r = s.get(f"/library/documents/{doc_id}")
    assert r.status_code == 200, r.text
    return dict(r.json())


def activate(s: LoggedIn, doc_id: str) -> dict[str, Any]:
    d = doc(s, doc_id)
    r = s.post(
        f"/library/documents/{doc_id}/status", json={"version": d["version"], "status": "ACTIVE"}
    )
    assert r.status_code == 200, r.text
    return dict(r.json())


def ready(s: LoggedIn, org_id: Any, **body: Any) -> dict[str, Any]:
    """An ACTIVE document with one CLEAN version."""
    d = new_doc(s, org_id, **body)
    r = upload(s, d["id"])
    assert r.status_code == 201 and r.json()["versions"][0]["scan_status"] == "clean", r.text
    return activate(s, d["id"])


def share(s: LoggedIn, d: dict[str, Any], aid: str, number: int = 1) -> Any:
    v = next(v for v in d["versions"] if v["number"] == number)
    return s.post(
        f"/library/documents/{d['id']}/shares",
        json={"audit_id": aid, "version_id": v["id"], "note": "For the audit"},
    )


def shared(s: LoggedIn, aid: str) -> list[dict[str, Any]]:
    r = s.get(f"/audits/{aid}/documents")
    assert r.status_code == 200, r.text
    return list(r.json())


@pytest.fixture
def audit(eng: Engagement) -> str:  # noqa: F811
    return str(create_audit(eng)["id"])


# --------------------------------------------------------------------------- library


def test_library_documents_versions_history_and_database_immutability(
    eng: Engagement,  # noqa: F811
    db: Session,
) -> None:
    org = eng.client.id
    d = new_doc(
        eng.client_user,
        org,
        tags=["iso", " ISO ", "access"],
        review_date=str(today() + timedelta(days=10)),
        expiry_date=str(today() + timedelta(days=200)),
    )
    assert d["reference"] == "DOC-001" and d["status"] == "DRAFT"
    assert d["owner"]["id"] == str(eng.client_user.user.id)
    assert d["tags"] == ["iso", "access"] and d["review_due"] is False  # only when ACTIVE
    # Validation.
    org_url = f"/organizations/{org}/library/documents"
    r = eng.client_user.post(
        org_url, json={"title": "ab", "doc_type": "policy", "classification": "internal"}
    )
    assert r.status_code == 422 and code(r) == "library.invalid_title"
    r = eng.client_user.post(
        org_url,
        json={
            "title": "Plan",
            "doc_type": "plan",
            "classification": "internal",
            "review_date": str(today() + timedelta(days=9)),
            "expiry_date": str(today()),
        },
    )
    assert r.status_code == 422 and code(r) == "library.review_after_expiry"
    # Idempotent creation.
    key = {"Idempotency-Key": "lib-create-1"}
    body = {"title": "Backup procedure", "doc_type": "procedure", "classification": "internal"}
    url = f"/api/v1{org_url}"
    hdr = {**eng.client_user.headers(), **key}
    first = eng.client_user.client.post(url, json=body, headers=hdr)
    again = eng.client_user.client.post(url, json=body, headers=hdr)
    assert first.status_code == 201 and again.status_code == 200
    assert first.json()["id"] == again.json()["id"] and first.json()["reference"] == "DOC-002"
    # Cannot activate without a clean version; infected versions are deleted.
    r = eng.client_user.post(
        f"/library/documents/{d['id']}/status", json={"version": d["version"], "status": "ACTIVE"}
    )
    assert r.status_code == 409 and code(r) == "library.no_clean_version"
    r = upload(eng.client_user, d["id"], INFECTED_PDF, "bad.pdf")
    assert r.status_code == 201 and r.json()["versions"][0]["scan_status"] == "infected"
    assert (
        db.scalar(
            select(func.count())
            .select_from(Notification)
            .where(
                Notification.user_id == eng.client_user.user.id,
                Notification.kind == "document_infected",
            )
        )
        == 1
    )
    r = upload(eng.client_user, d["id"])
    assert r.status_code == 201
    by_number = {v["number"]: v for v in r.json()["versions"]}
    v2 = by_number[2]
    assert [v["number"] for v in r.json()["versions"]] == [2, 1]  # newest first
    assert v2["number"] == 2 and v2["sha256"] == hashlib.sha256(PDF).hexdigest()
    assert r.json()["current_version"]["number"] == 2
    infected = by_number[1]
    r = eng.client_user.get(f"/library/documents/{d['id']}/versions/{infected['id']}/download")
    assert r.status_code == 410
    r = eng.client_user.get(f"/library/documents/{d['id']}/versions/{v2['id']}/download")
    assert r.status_code == 200 and r.content == PDF
    assert r.headers["content-disposition"].startswith("attachment")
    assert r.headers["x-content-type-options"] == "nosniff"
    a = activate(eng.client_user, d["id"])
    assert a["status"] == "ACTIVE" and a["review_due"] is True and a["expiring"] is False
    # Edits use optimistic versions; archive is the only way out, no deletion endpoint.
    r = eng.client_user.patch(
        f"/library/documents/{d['id']}", json={"version": a["version"], "title": "Access policy v2"}
    )
    assert r.status_code == 200 and r.json()["title"] == "Access policy v2"
    r = eng.client_user.patch(
        f"/library/documents/{d['id']}", json={"version": a["version"], "title": "Stale write"}
    )
    assert r.status_code == 409
    r = eng.client_user.client.delete(
        f"/api/v1/library/documents/{d['id']}", headers=eng.client_user.headers()
    )
    assert r.status_code == 405
    cur = doc(eng.client_user, d["id"])
    r = eng.client_user.post(
        f"/library/documents/{d['id']}/status",
        json={"version": cur["version"], "status": "ARCHIVED"},
    )
    assert r.status_code == 200 and r.json()["status"] == "ARCHIVED"
    r = eng.client_user.patch(
        f"/library/documents/{d['id']}",
        json={"version": r.json()["version"], "title": "Archived edit"},
    )
    assert r.status_code == 409 and code(r) == "library.archived"
    listed = eng.client_user.get(org_url).json()
    assert d["id"] not in [x["id"] for x in listed]
    assert d["id"] in [
        x["id"] for x in eng.client_user.get(org_url, params={"include_archived": True}).json()
    ]
    actions = [
        h["action"] for h in eng.client_user.get(f"/library/documents/{d['id']}/history").json()
    ]
    assert actions[0] == "created" and "version_uploaded" in actions and actions[-1] == "status"
    # Database: versions are immutable and cannot be deleted; history is append-only.
    with pytest.raises(DBAPIError):
        db.execute(
            text("UPDATE library_document_versions SET sha256 = 'x' WHERE id = :id"),
            {"id": v2["id"]},
        )
    db.rollback()
    with pytest.raises(DBAPIError):
        db.execute(text("DELETE FROM library_document_versions WHERE id = :id"), {"id": v2["id"]})
    db.rollback()
    ev = db.scalar(select(LibraryEvent.id).where(LibraryEvent.document_id == d["id"]))
    with pytest.raises(DBAPIError):
        db.execute(text("UPDATE library_events SET action = 'x' WHERE id = :id"), {"id": ev})
    db.rollback()
    with pytest.raises(DBAPIError):
        db.execute(text("DELETE FROM library_documents WHERE id = :id"), {"id": d["id"]})
    db.rollback()


def test_library_isolation_and_restricted_visibility(
    eng: Engagement,  # noqa: F811
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    org = eng.client.id
    public = new_doc(eng.client_user, org)
    restricted = new_doc(eng.client_user, org, title="Network diagram", classification="restricted")
    colleague = privileged(eng.client, Role.CLIENT_USER)
    seen = [x["id"] for x in colleague.get(f"/organizations/{org}/library/documents").json()]
    assert public["id"] in seen and restricted["id"] not in seen
    assert colleague.get(f"/library/documents/{restricted['id']}").status_code == 404
    # The administrator sees restricted documents.
    assert eng.client_admin.get(f"/library/documents/{restricted['id']}").status_code == 200
    # Provider users, other clients and viewers have no library access.
    for s in (eng.lead, eng.auditor):
        assert s.get(f"/organizations/{org}/library/documents").status_code == 404
        assert s.get(f"/library/documents/{public['id']}").status_code == 404
    other = make_org(OrganizationKind.CLIENT, name="Other client")
    stranger = privileged(other, Role.CLIENT_ADMIN)
    assert stranger.get(f"/library/documents/{public['id']}").status_code == 404
    assert stranger.get(f"/organizations/{org}/library/documents").status_code == 404
    viewer = privileged(eng.client, Role.VIEWER)
    assert viewer.get(f"/organizations/{org}/library/documents").status_code == 404


# --------------------------------------------------------------------------- sharing


def test_sharing_freezes_version_provider_sees_only_shared_and_revocation(
    eng: Engagement,  # noqa: F811
    audit: str,
    db: Session,
) -> None:
    d = ready(eng.client_user, eng.client.id)
    other = ready(eng.client_user, eng.client.id, title="Unshared plan", doc_type="plan")
    assert shared(eng.lead, audit) == []
    options = eng.client_user.get(f"/organizations/{eng.client.id}/library/shareable-audits").json()
    assert audit in [o["id"] for o in options]
    # Only the owner or an administrator shares; a colleague who can see it cannot.
    r = share(eng.client_admin, d, audit)
    assert r.status_code == 201, r.text
    s = r.json()["shares"][0]
    assert s["status"] == "ACTIVE" and s["version_number"] == 1
    assert share(eng.client_user, d, audit).status_code == 409  # already shared
    assert (
        db.scalar(
            select(func.count())
            .select_from(Notification)
            .where(Notification.user_id == eng.lead.user.id, Notification.kind == "document_shared")
        )
        == 1
    )
    # A new version does not change what the provider sees (frozen at share time).
    assert upload(eng.client_user, d["id"], PDF + b"\n% v2\n").status_code == 201
    rows = shared(eng.lead, audit)
    assert [x["reference"] for x in rows] == [d["reference"]]
    assert rows[0]["version"]["number"] == 1 and other["reference"] not in str(rows)
    r = eng.lead.get(f"/audits/{audit}/documents/{s['id']}/download")
    assert r.status_code == 200 and r.content == PDF
    assert (
        db.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(AuditEvent.action == "library.audit_download", AuditEvent.outcome == "success")
        )
        == 1
    )
    # Revocation: needs a note, keeps the metadata, stops the download.
    r = eng.client_user.post(
        f"/library/shares/{s['id']}/revoke", json={"version": s["version"], "note": "no"}
    )
    assert r.status_code == 422 and code(r) == "library.note_required"
    r = eng.client_user.post(
        f"/library/shares/{s['id']}/revoke",
        json={"version": s["version"], "note": "Superseded by v2"},
    )
    assert r.status_code == 200 and r.json()["shares"][0]["status"] == "REVOKED"
    rows = shared(eng.lead, audit)
    assert rows[0]["status"] == "REVOKED" and rows[0]["can_download"] is False
    r = eng.lead.get(f"/audits/{audit}/documents/{s['id']}/download")
    assert r.status_code == 403 and code(r) == "library.download_restricted"
    # Version 2 can now be shared.
    d2 = doc(eng.client_user, d["id"])
    assert share(eng.client_user, d2, audit, number=2).status_code == 201
    # Sharing with another client's audit or a closed audit is refused.
    db.execute(text("UPDATE audits SET status = 'CANCELLED' WHERE id = :id"), {"id": audit})
    db.flush()
    r = share(eng.client_user, doc(eng.client_user, other["id"]), audit)
    assert r.status_code in (403, 409)


def test_restricted_share_needs_a_second_administrator_and_download_is_limited(
    eng: Engagement,  # noqa: F811
    audit: str,
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    d = ready(eng.client_admin, eng.client.id, title="Firewall rules", classification="restricted")
    r = share(eng.client_admin, d, audit)
    assert r.status_code == 201
    s = r.json()["shares"][0]
    assert s["status"] == "PENDING_APPROVAL" and s["can_decide"] is False
    assert shared(eng.lead, audit) == []  # not visible before approval
    # The requester cannot approve their own share.
    r = eng.client_admin.post(f"/library/shares/{s['id']}/decision", json={"decision": "approve"})
    assert r.status_code == 403 and code(r) == "library.four_eyes"
    second = privileged(eng.client, Role.CLIENT_ADMIN)
    pend = second.get(f"/organizations/{eng.client.id}/library/pending-approvals").json()
    assert [p["share"]["id"] for p in pend] == [s["id"]] and pend[0]["share"]["can_decide"]
    assert (
        eng.client_user.get(f"/organizations/{eng.client.id}/library/pending-approvals").json()
        == []
    )
    r = second.post(f"/library/shares/{s['id']}/decision", json={"decision": "reject"})
    assert r.status_code == 422 and code(r) == "library.note_required"
    r = second.post(f"/library/shares/{s['id']}/decision", json={"decision": "approve"})
    assert r.status_code == 200 and r.json()["shares"][0]["status"] == "ACTIVE"
    # The database enforces four eyes too.
    with pytest.raises(DBAPIError):
        db.execute(
            text(
                "UPDATE library_shares SET decided_by_user_id = requested_by_user_id WHERE id = :id"
            ),
            {"id": s["id"]},
        )
    db.rollback()
    # Provider side: the lead and team reviewers download; a plain auditor does not.
    reviewer = privileged(eng.provider, Role.AUDITOR)
    for uid, role in ((eng.auditor.user.id, "auditor"), (reviewer.user.id, "reviewer")):
        r = eng.lead.post(f"/audits/{audit}/team", json={"user_id": str(uid), "role": role})
        assert r.status_code == 201, r.text
    row = shared(eng.auditor, audit)[0]
    assert row["classification"] == "restricted" and row["can_download"] is False
    r = eng.auditor.get(f"/audits/{audit}/documents/{s['id']}/download")
    assert r.status_code == 403
    assert reviewer.get(f"/audits/{audit}/documents/{s['id']}/download").status_code == 200
    assert eng.lead.get(f"/audits/{audit}/documents/{s['id']}/download").status_code == 200
    assert (
        db.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(AuditEvent.action == "library.audit_download", AuditEvent.outcome == "denied")
        )
        == 1
    )


# --------------------------------------------------------------------------- team


def _state(db: Session, aid: str) -> Any:
    audit = db.get(Audit, aid)
    assert audit is not None
    db.refresh(audit)
    return (
        audit.status,
        sorted(
            (c.framework, c.control_id, c.status)
            for c in db.scalars(
                select(ComplianceAssessment).where(ComplianceAssessment.audit_id == aid)
            )
        ),
        sorted(
            (str(r.id), r.inherent_level, r.residual_level, r.status)
            for r in db.scalars(select(AuditRisk).where(AuditRisk.audit_id == aid))
        ),
    )


def test_reviews_and_links_inform_but_never_decide(
    eng: Engagement,  # noqa: F811
    audit: str,
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    m = new_methodology(eng.lead, eng.provider.id)
    version = publish_methodology(eng.lead, m)
    r = eng.lead.post(
        f"/audits/{audit}/risk-register", json={"methodology_version_id": version["id"]}
    )
    assert r.status_code == 201, r.text
    risk = eng.lead.post(f"/audits/{audit}/risks", json={"title": "Weak access control"})
    assert risk.status_code == 201, risk.text
    rid = risk.json()["id"]
    d = ready(eng.client_user, eng.client.id)
    sid = share(eng.client_user, d, audit).json()["shares"][0]["id"]
    before = _state(db, audit)
    base = f"/audits/{audit}/documents/{sid}"
    # The client cannot review or link; a provider user outside the team cannot either.
    assert eng.client_user.post(f"{base}/reviews", json={"status": "accepted"}).status_code == 403
    outsider = privileged(eng.provider, Role.AUDITOR)
    assert outsider.post(f"{base}/reviews", json={"status": "accepted"}).status_code == 403
    assert (
        outsider.post(
            f"{base}/links",
            json={"kind": "compliance", "framework": "iso_27001", "control_id": "A.5.15"},
        ).status_code
        == 403
    )
    # Reviews: non-accepted needs a note; internal notes stay on the provider side.
    r = eng.lead.post(f"{base}/reviews", json={"status": "outdated"})
    assert r.status_code == 422 and code(r) == "library.note_required"
    r = eng.lead.post(
        f"{base}/reviews",
        json={
            "status": "outdated",
            "note": "Dated 2019",
            "internal_note": "Ask for the 2025 version",
        },
    )
    assert r.status_code == 201 and r.json()["latest_review"]["status"] == "outdated"
    r = eng.lead.post(f"{base}/reviews", json={"status": "accepted"})
    assert r.status_code == 201 and len(r.json()["reviews"]) == 2
    client_view = shared(eng.client_user, audit)[0]
    assert client_view["reviews"][0]["internal_note"] is None
    assert client_view["reviews"][0]["reviewed_by"] is None and client_view["links"] == []
    # Links: compliance control, risk; invalid targets refused; duplicates refused.
    r = eng.lead.post(
        f"{base}/links",
        json={"kind": "compliance", "framework": "iso_27001", "control_id": "A.5.15"},
    )
    assert r.status_code == 201, r.text
    lid = r.json()["links"][0]["id"]
    r = eng.lead.post(
        f"{base}/links",
        json={"kind": "compliance", "framework": "iso_27001", "control_id": "A.5.15"},
    )
    assert r.status_code == 409 and code(r) == "library.link_exists"
    r = eng.lead.post(
        f"{base}/links", json={"kind": "compliance", "framework": "iso_27001", "control_id": "Z.9"}
    )
    assert r.status_code == 422 and code(r) == "library.invalid_target"
    r = eng.lead.post(
        f"{base}/links",
        json={"kind": "finding", "target_id": "00000000-0000-0000-0000-000000000001"},
    )
    assert r.status_code == 422 and code(r) == "library.invalid_target"
    r = eng.lead.post(
        f"{base}/links",
        json={"kind": "risk", "target_id": rid, "note": "Policy covers access reviews"},
    )
    assert r.status_code == 201, r.text
    assert [x["target_id"] for x in r.json()["risk_sources"]] == [rid]
    sources = eng.lead.get(f"/audits/{audit}/risks/{rid}").json()["sources"]
    assert [s["kind"] for s in sources] == ["document"]
    found = eng.lead.get(
        f"/audits/{audit}/documents/links",
        params={"kind": "compliance", "framework": "iso_27001", "control_id": "A.5.15"},
    ).json()
    assert [f["share_id"] for f in found] == [sid] and found[0]["review_status"] == "accepted"
    # Nothing was decided by the document: statuses, levels and the audit are unchanged.
    assert _state(db, audit) == before
    r = eng.lead.post(f"{base}/links/{lid}/remove")
    assert r.status_code == 200 and r.json()["links"] == []
    assert eng.lead.post(f"{base}/links/{lid}/remove").status_code == 409
    # Revoking the share withdraws the risk source too.
    s = doc(eng.client_user, d["id"])["shares"][0]
    r = eng.client_user.post(
        f"/library/shares/{sid}/revoke", json={"version": s["version"], "note": "Wrong document"}
    )
    assert r.status_code == 200
    assert eng.lead.get(f"/audits/{audit}/risks/{rid}").json()["sources"] == []
    assert _state(db, audit) == before
    r = eng.lead.post(f"{base}/reviews", json={"status": "accepted"})
    assert r.status_code == 409


# --------------------------------------------------------------------------- reuse


def test_reuse_in_requests_and_questionnaires(
    eng: Engagement,  # noqa: F811
    audit: str,
    db: Session,
) -> None:
    d = ready(eng.client_user, eng.client.id)
    restricted = ready(
        eng.client_admin, eng.client.id, title="Secret plan", classification="restricted"
    )
    opts = eng.client_user.get(f"/audits/{audit}/documents/reusable").json()
    assert [o["reference"] for o in opts] == [d["reference"]]  # restricted not visible to user
    admin_opts = {
        o["reference"]: o
        for o in eng.client_admin.get(f"/audits/{audit}/documents/reusable").json()
    }
    assert admin_opts[restricted["reference"]]["usable"] is False
    assert eng.lead.get(f"/audits/{audit}/documents/reusable").status_code == 403
    # Request.
    req = eng.lead.post(
        f"/audits/{audit}/requests",
        json={
            "kind": "document",
            "title": "Access control policy",
            "description": "Current signed version",
            "due_date": str(today() + timedelta(days=7)),
        },
    )
    assert req.status_code == 201, req.text
    rid = req.json()["id"]
    vid = d["versions"][0]["id"]
    r = eng.client_user.post(
        f"/audits/{audit}/requests/{rid}/files/from-library", json={"library_version_id": vid}
    )
    assert r.status_code == 201, r.text
    f = r.json()
    assert f["sha256"] == d["versions"][0]["sha256"] and f["scan_status"] == "clean"
    row = db.get(OperationFile, f["id"])
    assert row is not None and row.provenance["library_version_id"] == vid
    rows = shared(eng.lead, audit)
    assert rows[0]["origin"] == "request" and rows[0]["status"] == "ACTIVE"
    r = eng.client_admin.post(
        f"/audits/{audit}/requests/{rid}/files/from-library",
        json={"library_version_id": restricted["versions"][0]["id"]},
    )
    assert r.status_code == 409 and code(r) == "library.restricted_needs_share"
    # Questionnaire file answer.
    t = publish_template(eng.lead, new_template(eng.lead, eng.provider.id))
    q = eng.lead.post(
        f"/audits/{audit}/questionnaires",
        json={
            "template_version_id": t["id"],
            "due_date": str(today() + timedelta(days=14)),
            "send": True,
        },
    )
    assert q.status_code == 201, q.text
    qid = q.json()["id"]
    r = eng.client_user.put(
        f"/audits/{audit}/questionnaires/{qid}/answers/access_policy", json={"value": "yes"}
    )
    assert r.status_code == 200, r.text
    r = eng.client_user.post(
        f"/audits/{audit}/questionnaires/{qid}/answers/access_policy_doc/files/from-library",
        json={"library_version_id": vid},
    )
    assert r.status_code == 201, r.text
    assert r.json()["answer"]["files"][0]["sha256"] == d["versions"][0]["sha256"]
    # The same share is reused (one open share per audit and version).
    assert len(shared(eng.lead, audit)) == 1


# --------------------------------------------------------------------------- report etc.


def test_report_section_dashboards_and_reminders(
    eng: Engagement,  # noqa: F811
    audit: str,
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    d = ready(
        eng.client_user,
        eng.client.id,
        title="<script>alert(1)</script> policy",
        review_date=str(today() + timedelta(days=5)),
        expiry_date=str(today() + timedelta(days=6)),
    )
    sid = share(eng.client_user, d, audit).json()["shares"][0]["id"]
    a = db.get(Audit, audit)
    assert a is not None
    section = lib_eng.snapshot_section(db, a)
    assert [x["reference"] for x in section] == [d["reference"]]
    assert section[0]["sha256"] == d["versions"][0]["sha256"]
    assert section[0]["review_status"] is None
    for key in ("compliance", 4), ("risk_register", 2):
        tpl = rtpl.TEMPLATES[key]
        fn = dict(tpl.sections)["library_documents"]
        for lang in ("ro", "en"):
            ctx = rtpl.Context(
                {"audit": {"reference": "AUD-1", "title": "T"}, "library_documents": section},
                {"report_id": "x" * 8, "number": 1},
                {},
                {},
                lang,
                False,
            )
            html = render_html(rtpl.Document("t", "s", False, lang, "h", fn(ctx))).decode()
            assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
            assert d["versions"][0]["sha256"] in html
    # Earlier templates have no such section.
    assert "library_documents" not in rtpl.TEMPLATES[("compliance", 3)].section_keys()
    assert "library_documents" not in rtpl.TEMPLATES[("risk_register", 1)].section_keys()

    # Dashboards.
    def counters(s: LoggedIn, kind: str) -> dict[str, int]:
        r = s.get(f"/dashboards/{kind}")
        assert r.status_code == 200, r.text
        return {c["key"]: c["value"] for c in r.json()["counters"]}

    assert counters(eng.lead, "lead")["documents_to_review"] == 1
    client = counters(eng.client_user, "client")
    assert client["documents_to_review"] == 1 and client["documents_expiring"] == 1
    r = eng.lead.post(f"/audits/{audit}/documents/{sid}/reviews", json={"status": "accepted"})
    assert r.status_code == 201
    assert counters(eng.lead, "lead")["documents_to_review"] == 0
    restricted = ready(eng.client_admin, eng.client.id, title="Keys", classification="restricted")
    assert share(eng.client_admin, restricted, audit).status_code == 201
    second = privileged(eng.client, Role.CLIENT_ADMIN)
    assert counters(second, "client")["document_approvals"] == 1
    assert counters(eng.client_admin, "client")["document_approvals"] == 0
    # Reminders: once per date.
    counts = maintenance.run(db)
    assert counts["library_reminders"] >= 2
    assert maintenance.run(db)["library_reminders"] == 0
    kinds = set(
        db.scalars(select(Notification.kind).where(Notification.user_id == eng.client_user.user.id))
    )
    assert {"document_review_due", "document_expiring"} <= {str(k) for k in kinds}
    # Expired document still shared: the lead is told.
    db.execute(
        text("UPDATE library_documents SET review_date = NULL, expiry_date = :d WHERE id = :id"),
        {"d": today() - timedelta(days=1), "id": d["id"]},
    )
    db.flush()
    maintenance.run(db)
    assert (
        db.scalar(
            select(func.count())
            .select_from(Notification)
            .where(
                Notification.user_id == eng.lead.user.id,
                Notification.kind == "document_share_expired",
            )
        )
        == 1
    )
    assert db.scalar(select(func.count()).select_from(LibraryDocumentVersion)) >= 2
