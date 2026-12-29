"""Sprint 06 — audit reporting: workflow, four-eyes, integrity, tenancy, exports.

The data set is produced through the real flows: an engagement ready for testing
(scope, authorization, control proof), a cloud TLS task whose results become evidence
and DETECTED findings, and a CVE correlation (POTENTIAL_MATCH) from the versioned NVD /
KEV / EPSS fixtures. Nothing is inserted behind the API except where a test attacks the
database directly.
"""

from __future__ import annotations

import hashlib
import io
from dataclasses import dataclass
from typing import Any

import pytest
from pypdf import PdfReader
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rbac import Role
from app.models import AuditEvent, ReportVersion
from tests.conftest import API, LoggedIn, owner_role
from tests.technical_helpers import AgentClient, raw_result, ready_engagement
from tests.test_audits import Engagement, eng, link, privileged, transition  # noqa: F401
from tests.test_technical import cloud, create_task, run_cloud_task  # noqa: F401
from tests.test_vuln_workflow import add_software, ingest

TLS_RAW = {
    "days_remaining": -2,
    "hostname_match": True,
    "key_type": "RSA",
    "key_bits": 1024,
    "signature_algorithm": "sha1WithRSAEncryption",
    "self_signed": False,
    "chain_trusted": True,
}


@dataclass
class Rep:
    e: Engagement
    audit_id: str
    reviewer: LoggedIn  # independent team reviewer (org role AUDITOR, team role reviewer)
    findings: dict[str, dict[str, Any]]
    match_id: str

    @property
    def base(self) -> str:
        return f"/audits/{self.audit_id}/reports"


@pytest.fixture
def rep(eng: Engagement, privileged, monkeypatch, cloud: AgentClient, db: Session) -> Rep:  # noqa: F811
    ready = ready_engagement(eng, privileged, monkeypatch)
    aid = ready.audit_id
    body = {"profile_key": "TLS_SECURITY", "location": "cloud", "asset_id": ready.asset["id"]}
    r = create_task(eng.lead, aid, **body)
    assert r.status_code == 201, r.text
    run_cloud_task(cloud, [raw_result("tls.certificate", "portal.acme.example", TLS_RAW)])
    findings = {f["rule_id"]: f for f in eng.lead.get(f"/audits/{aid}/technical/findings").json()}
    url = f"/audits/{aid}/technical/findings"
    r = eng.lead.post(
        f"{url}/{findings['tls.cert_expired']['id']}/review",
        json={"status": "CONFIRMED", "note": "Verified in the browser."},
    )
    assert r.status_code == 200, r.text
    r = eng.lead.post(
        f"{url}/{findings['tls.sha1_signature']['id']}/review",
        json={"status": "REJECTED", "note": "Intermediate certificate, not the leaf."},
    )
    assert r.status_code == 200, r.text
    ingest(db)
    add_software(eng.lead, eng.client.id, ready.asset["id"])
    assert eng.lead.post(f"/audits/{aid}/vulnerabilities/correlate").status_code == 200
    match = eng.lead.get(f"/audits/{aid}/vulnerabilities").json()["items"][0]
    assert match["status"] == "POTENTIAL_MATCH"
    r = eng.lead.post(
        f"/audits/{aid}/team", json={"user_id": str(eng.auditor.user.id), "role": "reviewer"}
    )
    assert r.status_code == 201, r.text
    return Rep(eng, aid, eng.auditor, findings, match["id"])


def new_report(r: Rep, kind: str = "technical") -> str:
    resp = r.e.lead.post(r.base, json={"kind": kind})
    assert resp.status_code == 201, resp.text
    return str(resp.json()["id"])


def generate(r: Rep, rid: str, s: LoggedIn | None = None, **body: Any) -> dict[str, Any]:
    resp = (s or r.e.lead).post(f"{r.base}/{rid}/versions", json=body)
    assert resp.status_code == 201, resp.text
    return dict(resp.json())


def act(r: Rep, s: LoggedIn, rid: str, vid: str, action: str, note: str | None = None):  # type: ignore[no-untyped-def]
    return s.post(
        f"{r.base}/{rid}/versions/{vid}/transition", json={"action": action, "note": note}
    )


def decide_all(r: Rep, rid: str, vid: str, s: LoggedIn | None = None) -> int:
    items = (s or r.e.lead).get(f"{r.base}/{rid}/versions/{vid}/items").json()
    n = 0
    for it in items:
        if it["category"] == "unconfirmed" and it["decision"] is None:
            resp = (s or r.e.lead).post(
                f"{r.base}/{rid}/versions/{vid}/decisions",
                json={
                    "item_type": it["item_type"],
                    "item_id": it["id"],
                    "decision": "INSUFFICIENT_EVIDENCE",
                    "justification": "Not verified manually during this audit.",
                },
            )
            assert resp.status_code == 201, resp.text
            n += 1
    return n


def to_audit_review(r: Rep) -> None:
    for target in ("EVIDENCE_COLLECTION", "REVIEW"):
        resp = transition(r.e.lead, r.audit_id, target)
        assert resp.status_code == 200, resp.text


def approved(r: Rep, rid: str | None = None, **body: Any) -> tuple[str, dict[str, Any]]:
    rid = rid or new_report(r)
    v = generate(r, rid, **body)
    vid = v["id"]
    assert act(r, r.e.lead, rid, vid, "submit").status_code == 200
    decide_all(r, rid, vid)
    resp = act(r, r.e.lead, rid, vid, "complete_review")
    assert resp.status_code == 200, resp.text
    if r.e.lead.get(f"/audits/{r.audit_id}").json()["status"] != "REVIEW":
        to_audit_review(r)
    resp = act(r, r.reviewer, rid, vid, "approve", "Reviewed independently.")
    assert resp.status_code == 200, resp.text
    return rid, resp.json()


def confirm(r: Rep, rid: str, vid: str, **extra: Any) -> dict[str, Any]:
    """The signer confirms the exact approved PDF (Sprint 06.2): its SHA-256."""
    v = r.e.lead.get(f"{r.base}/{rid}/versions/{vid}").json()
    return {"document_sha256": v["artifact_pdf_sha256"] or "0" * 64, **extra}


def remove_member(r: Rep, user_id: Any) -> None:
    team = r.e.lead.get(f"/audits/{r.audit_id}/team").json()
    member = next(m for m in team if m["user"]["id"] == str(user_id))
    resp = r.e.lead.client.delete(
        f"{API}/audits/{r.audit_id}/team/{member['id']}", headers=r.e.lead.headers()
    )
    assert resp.status_code == 204, resp.text


@pytest.fixture
def sandbox(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(get_settings(), "report_signature_provider", "sandbox")


def draft(rep: Rep, rid: str, vid: str, fmt: str = "pdf", who: Any = None) -> Any:
    """Sprint 06.1: a DRAFT rendering goes through a render job (inline in tests)."""
    client = who or rep.e.lead
    job = client.post(f"{rep.base}/{rid}/versions/{vid}/render-jobs", json={"format": fmt})
    assert job.status_code == 202, job.text
    assert job.json()["status"] == "COMPLETED", job.json()
    return client.get(
        f"{rep.base}/{rid}/versions/{vid}/render-jobs/{job.json()['id']}/download?format={fmt}"
    )


def pdf_text(data: bytes) -> str:
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(data)).pages)


# --------------------------------------------------------------------------- workflow


def test_full_workflow_to_publication(rep: Rep, sandbox: None, db: Session) -> None:
    rid = new_report(rep)
    v = generate(rep, rid, language="ro")
    vid = v["id"]
    assert v["status"] == "DRAFT" and v["number"] == 1 and v["previous_version_id"] is None
    assert v["template_key"] == "technical" and v["template_version"] == 3  # Sprint 16
    assert v["risk_model_version"] is not None
    # Data set: confirmed / unconfirmed / false positive kept apart.
    assert v["dataset"]["findings"] == {"confirmed": 1, "unconfirmed": 1, "false_positive": 1}
    assert v["dataset"]["vulnerabilities"]["unconfirmed"] == 1
    assert v["undecided_items"] > 0
    assert set(v["allowed_actions"]) == {"edit", "decide", "submit"}

    # The snapshot download is exactly what was hashed.
    snap = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}/snapshot")
    assert snap.status_code == 200
    assert hashlib.sha256(snap.content).hexdigest() == v["snapshot_sha256"]
    assert snap.headers["x-content-sha256"] == v["snapshot_sha256"]

    r = rep.e.lead.patch(
        f"{rep.base}/{rid}/versions/{vid}",
        json={"auditor_conclusion": "Configurația TLS necesită remediere înainte de lansare."},
    )
    assert r.status_code == 200, r.text
    assert act(rep, rep.e.lead, rid, vid, "complete_review").status_code == 409
    assert act(rep, rep.e.lead, rid, vid, "submit").json()["status"] == "AUDITOR_REVIEW"
    # Text is frozen outside DRAFT.
    r = rep.e.lead.patch(f"{rep.base}/{rid}/versions/{vid}", json={"recommendations": "x"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "report.not_editable"
    r = act(rep, rep.e.lead, rid, vid, "complete_review")
    assert r.status_code == 409 and r.json()["error"]["code"] == "report.undecided_items"

    # DETECTED never becomes CONFIRMED through the report.
    detected = rep.findings["tls.weak_key"]["id"]
    r = rep.e.lead.post(
        f"{rep.base}/{rid}/versions/{vid}/decisions",
        json={
            "item_type": "finding",
            "item_id": detected,
            "decision": "CONFIRM",
            "justification": "Looks right to me, confirm it.",
        },
    )
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "report.confirm_requires_source_confirmation"
    r = rep.e.lead.post(
        f"{rep.base}/{rid}/versions/{vid}/decisions",
        json={
            "item_type": "finding",
            "item_id": detected,
            "decision": "REJECT",
            "justification": "short",
        },
    )
    assert r.status_code == 422  # justification required
    assert decide_all(rep, rid, vid) >= 3
    r = act(rep, rep.e.lead, rid, vid, "complete_review")
    assert r.status_code == 200 and r.json()["status"] == "REVIEWER_APPROVAL"

    # The lead auditor cannot approve (independent reviewer only), the audit must be in review.
    r = act(rep, rep.e.lead, rid, vid, "approve")
    assert r.status_code == 403
    r = act(rep, rep.reviewer, rid, vid, "approve")
    assert r.status_code == 409 and r.json()["error"]["code"] == "report.audit_not_in_review"
    to_audit_review(rep)
    r = act(rep, rep.reviewer, rid, vid, "approve", "Checked against the evidence.")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "APPROVED" and body["approved_by"]["id"] == str(rep.reviewer.user.id)
    assert body["artifact_pdf_sha256"] and body["artifact_html_sha256"]

    # Final artifact: stored, hash-checked, FINAL, no DRAFT marking.
    pdf = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}/render?format=pdf")
    assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf"
    assert hashlib.sha256(pdf.content).hexdigest() == body["artifact_pdf_sha256"]
    assert pdf.headers["cache-control"] == "no-store"
    assert pdf.headers["content-disposition"].startswith("attachment;")
    txt = pdf_text(pdf.content)
    assert "FINAL" in txt and "CIORNĂ" not in txt
    assert "Configurația TLS necesită remediere" in txt  # diacritics survive
    assert v["snapshot_sha256"] in txt.replace("\n", "")

    ver = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}/verify").json()
    assert ver == {
        "snapshot_hash_ok": True,
        "final": True,
        "artifacts_stored_ok": True,
        "reproducible": True,
        "signature_ok": None,
        "artifact_profile": "pdfa-2b/1",
        "pdfa_status": "NOT_EXECUTED",
    }

    # Not published yet: the client sees nothing.
    assert rep.e.client_admin.get(rep.base).json() == []
    assert rep.e.client_admin.get(f"{rep.base}/{rid}/versions/{vid}").status_code == 404
    assert rep.e.client_admin.get(f"{rep.base}/{rid}/versions/{vid}/render").status_code == 404

    assert act(rep, rep.e.lead, rid, vid, "publish").status_code == 409  # not signed
    r = rep.e.lead.post(f"{rep.base}/{rid}/versions/{vid}/signature", json=confirm(rep, rid, vid))
    assert r.status_code == 200, r.text
    signed = r.json()
    assert signed["status"] == "SIGNED"
    s = signed["signatures"][0]
    assert s["provider"] == "sandbox" and s["qualified"] is False and s["legal_effect"] == "none"
    assert s["artifact_sha256"] == body["artifact_pdf_sha256"]
    assert rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}/verify").json()["signature_ok"] is True
    # Signing does not modify the document.
    again = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}/render?format=pdf")
    assert again.content == pdf.content

    r = act(rep, rep.e.lead, rid, vid, "publish")
    assert r.status_code == 200 and r.json()["status"] == "PUBLISHED"

    # Client: published versions only, read-only, no work data.
    reports = rep.e.client_admin.get(rep.base).json()
    assert [x["id"] for x in reports] == [rid] and reports[0]["latest"]["status"] == "PUBLISHED"
    detail = rep.e.client_admin.get(f"{rep.base}/{rid}/versions/{vid}").json()
    assert detail["events"] == [] and detail["decisions"] == [] and detail["allowed_actions"] == []
    assert detail["auditor_conclusion"] is None
    cpdf = rep.e.client_admin.get(f"{rep.base}/{rid}/versions/{vid}/render?format=pdf")
    assert cpdf.status_code == 200 and cpdf.content == pdf.content
    assert rep.e.client_admin.get(f"{rep.base}/{rid}/versions/{vid}/items").status_code == 404
    assert rep.e.client_admin.get(f"{rep.base}/{rid}/versions/{vid}/snapshot").status_code == 404
    assert (
        rep.e.client_admin.patch(
            f"{rep.base}/{rid}/versions/{vid}", json={"auditor_conclusion": "Client edit"}
        ).status_code
        == 403
    )
    assert act(rep, rep.e.client_admin, rid, vid, "submit").status_code == 403

    # History: every step, with actors.
    hist = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}").json()["events"]
    steps = [(h["from_status"], h["to_status"]) for h in hist if h["kind"] == "status"]
    assert steps == [
        ("DRAFT", "AUDITOR_REVIEW"),
        ("AUDITOR_REVIEW", "REVIEWER_APPROVAL"),
        ("REVIEWER_APPROVAL", "APPROVED"),
        ("APPROVED", "SIGNATURE_PENDING"),
        ("SIGNATURE_PENDING", "SIGNED"),
        ("SIGNED", "PUBLISHED"),
    ]
    # Audit log entries never carry report content.
    events = db.scalars(select(AuditEvent).where(AuditEvent.action.like("report.%"))).all()
    assert events and all("necesită remediere" not in str(e.details) for e in events)

    # Correction: new version with reason; the published one stays as it is.
    r = rep.e.lead.post(f"{rep.base}/{rid}/versions", json={})
    assert r.status_code == 422 and r.json()["error"]["code"] == "report.correction_reason_required"
    v2 = generate(rep, rid, reason="Corecție: date actualizate după retestare.")
    assert v2["number"] == 2 and v2["previous_version_id"] == vid and v2["status"] == "DRAFT"
    assert v2["auditor_conclusion"].startswith("Configurația TLS")  # carried over as a draft
    still = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}").json()
    assert (
        still["status"] == "PUBLISHED"
        and still["artifact_pdf_sha256"] == body["artifact_pdf_sha256"]
    )
    # The client still sees only the published version 1.
    vs = rep.e.client_admin.get(f"{rep.base}/{rid}/versions").json()
    assert [x["number"] for x in vs] == [1]


def test_signature_unavailable_without_provider(rep: Rep) -> None:
    rid, v = approved(rep)
    r = rep.e.lead.post(
        f"{rep.base}/{rid}/versions/{v['id']}/signature", json=confirm(rep, rid, v["id"])
    )
    assert r.status_code == 409 and r.json()["error"]["code"] == "report.signature_unavailable"
    assert rep.e.lead.get(f"{rep.base}/{rid}/versions/{v['id']}").json()["status"] == "APPROVED"
    dash = rep.e.lead.get("/reports/dashboard").json()
    assert dash["signature"] == {
        "available": False,
        "provider": None,
        "qualified": False,
        "legal_effect": None,
    }


def test_sandbox_signature_refused_outside_test(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from app.services.reports import signature as sig

    monkeypatch.setattr(get_settings(), "report_signature_provider", "sandbox")
    monkeypatch.setattr(get_settings(), "environment", "production")
    with pytest.raises(sig.SignatureUnavailableError):
        sig.get_provider()


def test_failed_signature_is_a_separate_state(rep: Rep, sandbox: None, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from app.services.reports import signature as sig

    rid, v = approved(rep)
    vid = v["id"]

    def broken(self: Any, request: sig.SigningRequest) -> sig.InitiateResult:
        raise RuntimeError("provider down")

    monkeypatch.setattr(sig.SandboxSignatureProvider, "initiate", broken)
    r = rep.e.lead.post(f"{rep.base}/{rid}/versions/{vid}/signature", json=confirm(rep, rid, vid))
    assert r.status_code == 200
    assert r.json()["status"] == "SIGNATURE_FAILED"
    assert r.json()["signatures"][0]["error_code"] == "provider_error"
    assert act(rep, rep.e.lead, rid, vid, "publish").status_code == 409
    monkeypatch.undo()
    monkeypatch.setattr(get_settings(), "report_signature_provider", "sandbox")
    r = rep.e.lead.post(f"{rep.base}/{rid}/versions/{vid}/signature", json=confirm(rep, rid, vid))
    assert r.json()["status"] == "SIGNED" and len(r.json()["signatures"]) == 2


def test_return_to_draft_requires_justification(rep: Rep) -> None:
    rid = new_report(rep, "executive")
    vid = generate(rep, rid)["id"]
    act(rep, rep.e.lead, rid, vid, "submit")
    r = act(rep, rep.e.lead, rid, vid, "return", "short")
    assert r.status_code == 422
    r = act(rep, rep.e.lead, rid, vid, "return", "Missing the executive summary.")
    assert r.status_code == 200 and r.json()["status"] == "DRAFT"
    assert r.json()["submitted_by"] is None


# --------------------------------------------------------------------------- four-eyes


def test_four_eyes_author_and_editor_cannot_approve(rep: Rep, privileged, db: Session) -> None:  # type: ignore[no-untyped-def]
    # A second lead auditor (organisation role) who is the team's reviewer: has both
    # report:manage (organisation role) and audit:review (team role).
    other = privileged(rep.e.provider, Role.LEAD_AUDITOR)
    remove_member(rep, rep.reviewer.user.id)
    r = rep.e.lead.post(
        f"/audits/{rep.audit_id}/team", json={"user_id": str(other.user.id), "role": "reviewer"}
    )
    assert r.status_code == 201, r.text
    to_audit_review(rep)

    # (1) other is the author.
    rid = new_report(rep)
    vid = generate(rep, rid, s=other)["id"]
    act(rep, rep.e.lead, rid, vid, "submit")
    decide_all(rep, rid, vid)
    act(rep, rep.e.lead, rid, vid, "complete_review")
    detail = other.get(f"{rep.base}/{rid}/versions/{vid}").json()
    assert "approve" not in detail["allowed_actions"]
    r = act(rep, other, rid, vid, "approve")
    assert r.status_code == 403 and r.json()["error"]["code"] == "report.four_eyes"
    denied = db.scalars(
        select(AuditEvent).where(
            AuditEvent.action == "report.approve", AuditEvent.outcome == "denied"
        )
    ).all()
    assert denied

    # (2) other edited the text of the draft.
    vid2 = generate(rep, rid)["id"]
    r = other.patch(f"{rep.base}/{rid}/versions/{vid2}", json={"executive_summary": "Rezumat"})
    assert r.status_code == 200
    act(rep, rep.e.lead, rid, vid2, "submit")
    decide_all(rep, rid, vid2)
    act(rep, rep.e.lead, rid, vid2, "complete_review")
    r = act(rep, other, rid, vid2, "approve")
    assert r.status_code == 403 and r.json()["error"]["code"] == "report.four_eyes"

    # (3) other recorded an item decision.
    vid3 = generate(rep, rid)["id"]
    decide_all(rep, rid, vid3, s=other)
    act(rep, rep.e.lead, rid, vid3, "submit")
    act(rep, rep.e.lead, rid, vid3, "complete_review")
    r = act(rep, other, rid, vid3, "approve")
    assert r.status_code == 403
    # Earlier versions were superseded by the newer ones, never deleted.
    statuses = {
        v["number"]: v["status"] for v in rep.e.lead.get(f"{rep.base}/{rid}/versions").json()
    }
    assert statuses == {1: "SUPERSEDED", 2: "SUPERSEDED", 3: "REVIEWER_APPROVAL"}


def test_db_four_eyes_constraint(rep: Rep, db: Session) -> None:
    _rid, v = approved(rep)
    _trigger_refuses(
        db,
        "UPDATE report_versions SET approved_by_user_id = generated_by_user_id WHERE id = :id",
        id=v["id"],
    )


# --------------------------------------------------------------------------- versioning


def test_change_after_approval_invalidates_unsigned_version(rep: Rep) -> None:
    rid, v = approved(rep)
    v2 = generate(rep, rid)
    assert v2["number"] == 2
    old = rep.e.lead.get(f"{rep.base}/{rid}/versions/{v['id']}").json()
    assert old["status"] == "INVALIDATED"
    # The invalidated version keeps its artifact hashes but can no longer be signed.
    assert old["artifact_pdf_sha256"] == v["artifact_pdf_sha256"]
    r = rep.e.lead.post(
        f"{rep.base}/{rid}/versions/{v['id']}/signature", json=confirm(rep, rid, v["id"])
    )
    assert r.status_code == 409
    # And can no longer be rendered at all (neither FINAL nor as a draft).
    pdf = rep.e.lead.get(f"{rep.base}/{rid}/versions/{v['id']}/render?format=pdf")
    assert pdf.status_code == 404
    r = rep.e.lead.post(f"{rep.base}/{rid}/versions/{v['id']}/render-jobs", json={})
    assert r.status_code == 409 and r.json()["error"]["code"] == "report.draft_render_not_allowed"


def test_snapshot_is_never_recalculated(rep: Rep, db: Session) -> None:
    rid = new_report(rep)
    v = generate(rep, rid)
    # Source data changes after generation (auditor confirms the CVE match).
    r = rep.e.lead.post(
        f"/audits/{rep.audit_id}/vulnerabilities/{rep.match_id}/decision",
        json={"status": "CONFIRMED", "note": "Version verified on the host."},
    )
    assert r.status_code == 200
    same = rep.e.lead.get(f"{rep.base}/{rid}/versions/{v['id']}").json()
    assert same["snapshot_sha256"] == v["snapshot_sha256"] and same["dataset"] == v["dataset"]
    fresh = generate(rep, rid)
    assert fresh["snapshot_sha256"] != v["snapshot_sha256"]
    assert fresh["dataset"]["vulnerabilities"]["confirmed"] == 1


def test_concurrent_generation_is_serialised(rep: Rep, db: Session) -> None:
    from sqlalchemy.exc import IntegrityError

    rid = new_report(rep)
    v1 = generate(rep, rid)
    row = db.get(ReportVersion, v1["id"])
    assert row is not None
    # A second version with the same number (what a lost race would produce) is refused
    # by UNIQUE(report_id, number).
    with pytest.raises(IntegrityError), db.begin_nested():
        db.execute(
            text(
                "INSERT INTO report_versions SELECT (r).* FROM (SELECT "
                "jsonb_populate_record(NULL::report_versions, to_jsonb(v) || "
                "jsonb_build_object('id', gen_random_uuid(), 'previous_version_id', NULL)) "
                "AS r FROM report_versions v WHERE v.id = :id) s"
            ),
            {"id": v1["id"]},
        )


def test_signature_pending_blocks_new_version(rep: Rep, db: Session) -> None:
    from app.core.reports import VersionStatus
    from app.services.reports import workflow as wf

    rid, v = approved(rep)
    row = db.get(ReportVersion, v["id"])
    assert row is not None
    wf._set_status(db, row, VersionStatus.SIGNATURE_PENDING, rep.e.lead.user.id)
    db.flush()
    r = rep.e.lead.post(f"{rep.base}/{rid}/versions", json={})
    assert r.status_code == 409 and r.json()["error"]["code"] == "report.signature_in_progress"


# --------------------------------------------------------------------------- DB integrity


def _trigger_refuses(db: Session, statement: str, **params: Any) -> None:
    """The statement fails because of a trigger or CHECK, not a missing privilege.

    Sprint 06.1: it runs as the owner role. The runtime role is stopped earlier by its
    grants, which ``tests/test_db_roles.py`` checks with a real runtime login.
    """
    with owner_role(db), pytest.raises(DBAPIError) as exc, db.begin_nested():
        db.execute(text(statement), params)
    assert "permission denied" not in str(exc.value.orig)


def _published(rep: Rep, sandbox_on: Any) -> tuple[str, dict[str, Any]]:
    rid, v = approved(rep)
    rep.e.lead.post(
        f"{rep.base}/{rid}/versions/{v['id']}/signature", json=confirm(rep, rid, v["id"])
    )
    r = act(rep, rep.e.lead, rid, v["id"], "publish")
    assert r.status_code == 200, r.text
    return rid, r.json()


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE report_versions SET auditor_conclusion = 'changed' WHERE id = :id",
        "UPDATE report_versions SET snapshot = '{}', snapshot_sha256 = "
        "encode(sha256(convert_to('{}','UTF8')),'hex') WHERE id = :id",
        "UPDATE report_versions SET artifact_pdf_sha256 = repeat('0', 64) WHERE id = :id",
        "UPDATE report_versions SET status = 'DRAFT' WHERE id = :id",
        "UPDATE report_versions SET published_at = now() WHERE id = :id",
        "UPDATE report_versions SET template_version = 1 WHERE id = :id",
        "DELETE FROM report_versions WHERE id = :id",
        "DELETE FROM report_version_events WHERE version_id = :id",
        "UPDATE report_item_decisions SET decision = 'CONFIRM' WHERE version_id = :id",
        "UPDATE report_signatures SET signature = 'forged' WHERE version_id = :id",
        "DELETE FROM report_signatures WHERE version_id = :id",
    ],
)
def test_published_version_is_immutable_in_db(
    rep: Rep, sandbox: None, db: Session, statement: str
) -> None:
    _rid, v = _published(rep, sandbox)
    _trigger_refuses(db, statement, id=v["id"])


@pytest.mark.parametrize("table", ["report_versions", "report_signatures", "report_item_decisions"])
def test_truncate_blocked(rep: Rep, db: Session, table: str) -> None:
    new_report(rep)
    _trigger_refuses(db, f"TRUNCATE {table} CASCADE")


def test_snapshot_tamper_is_rejected_by_hash_check(rep: Rep, db: Session) -> None:
    rid = new_report(rep)
    v = generate(rep, rid)
    # Even a draft: the snapshot is immutable and must match its hash.
    _trigger_refuses(
        db, "UPDATE report_versions SET snapshot = snapshot || ' ' WHERE id = :id", id=v["id"]
    )


def test_db_refuses_skipping_review_and_fake_signature(rep: Rep, db: Session) -> None:
    rid = new_report(rep)
    v = generate(rep, rid)
    for stmt in (
        "UPDATE report_versions SET status = 'APPROVED' WHERE id = :id",
        "UPDATE report_versions SET status = 'PUBLISHED' WHERE id = :id",
    ):
        _trigger_refuses(db, stmt, id=v["id"])
    _rid2, a = approved(rep, rid)
    # SIGNATURE_PENDING -> SIGNED without a completed signature row is refused.
    db.execute(
        text("UPDATE report_versions SET status = 'SIGNATURE_PENDING' WHERE id = :id"),
        {"id": a["id"]},
    )
    _trigger_refuses(db, "UPDATE report_versions SET status = 'SIGNED' WHERE id = :id", id=a["id"])
    # Decisions after approval are refused by the database as well.
    _trigger_refuses(
        db,
        "INSERT INTO report_item_decisions (id, version_id, organization_id, "
        "item_type, item_id, decision, justification, source_status, "
        "decided_by_user_id, decided_at) SELECT gen_random_uuid(), id, "
        "organization_id, 'finding', gen_random_uuid(), 'REJECT', "
        "'late decision text', 'DETECTED', generated_by_user_id, now() "
        "FROM report_versions WHERE id = :id",
        id=a["id"],
    )


# --------------------------------------------------------------------------- tenancy / access


def test_other_tenants_get_404(rep: Rep, make_org, privileged, sandbox: None) -> None:  # type: ignore[no-untyped-def]
    from app.core.rbac import OrganizationKind

    rid, v = _published(rep, sandbox)
    vid = v["id"]
    other_provider = make_org(OrganizationKind.PROVIDER, name="Other Firm")
    other_client = make_org(OrganizationKind.CLIENT, name="Other Client")
    for s in (
        privileged(other_provider, Role.LEAD_AUDITOR),
        privileged(other_client, Role.CLIENT_ADMIN),
    ):
        for path in (
            rep.base,
            f"{rep.base}/{rid}",
            f"{rep.base}/{rid}/versions/{vid}",
            f"{rep.base}/{rid}/versions/{vid}/render?format=pdf",
            f"{rep.base}/{rid}/versions/{vid}/render?format=html",
            f"{rep.base}/{rid}/versions/{vid}/snapshot",
            f"{rep.base}/{rid}/versions/{vid}/verify",
            f"/audits/{rep.audit_id}/compliance/assessments",
        ):
            assert s.get(path).status_code == 404, path
        assert s.post(rep.base, json={"kind": "executive"}).status_code == 404
        dash = s.get("/reports/dashboard").json()
        assert dash["published"] == 0 and dash["in_work"] == 0


def test_report_id_from_another_audit_is_404(rep: Rep) -> None:
    rid = new_report(rep)
    from tests.test_audits import create_audit

    other = create_audit(rep.e, title="Other audit")
    assert rep.e.lead.get(f"/audits/{other['id']}/reports/{rid}").status_code == 404


def test_access_after_revocation(rep: Rep, db: Session) -> None:
    rid = new_report(rep)
    vid = generate(rep, rid)["id"]
    # Team auditor added then removed: no more report work on this audit.
    remove_member(rep, rep.reviewer.user.id)
    act(rep, rep.e.lead, rid, vid, "submit")
    decide_all(rep, rid, vid)
    act(rep, rep.e.lead, rid, vid, "complete_review")
    to_audit_review(rep)
    r = act(rep, rep.reviewer, rid, vid, "approve")
    assert r.status_code == 403
    # Provider/client link revoked: read-only, nothing can change any more.
    db.execute(
        text(
            "UPDATE provider_client_links SET revoked_at = now() "
            "WHERE provider_organization_id = :p AND client_organization_id = :c"
        ),
        {"p": rep.e.provider.id, "c": rep.e.client.id},
    )
    db.flush()
    assert rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}").status_code == 200
    assert rep.e.lead.post(f"{rep.base}/{rid}/versions", json={}).status_code == 403
    assert act(rep, rep.e.lead, rid, vid, "return", "Changes are needed here.").status_code == 403


def test_client_user_cannot_create_or_generate(rep: Rep) -> None:
    assert rep.e.client_admin.post(rep.base, json={"kind": "executive"}).status_code == 403
    rid = new_report(rep)
    r = rep.e.client_admin.post(f"{rep.base}/{rid}/versions", json={})
    assert r.status_code == 403  # permission is checked first (and the denial audited)
    assert rep.e.client_admin.get(f"{rep.base}/{rid}").status_code == 404  # unpublished


def test_dashboard_counts(rep: Rep, sandbox: None) -> None:
    new_report(rep, "executive")  # no version: not counted
    rid = new_report(rep)
    generate(rep, rid)
    _published(rep, sandbox)
    dash = rep.e.lead.get("/reports/dashboard").json()
    assert (dash["in_work"], dash["published"]) == (1, 1)
    assert dash["signature"]["available"] is True and dash["signature"]["qualified"] is False
    cdash = rep.e.client_admin.get("/reports/dashboard").json()
    assert (cdash["in_work"], cdash["in_review"], cdash["published"]) == (0, 0, 1)


# --------------------------------------------------------------------------- content safety


def test_template_injection_and_xss_are_inert(rep: Rep) -> None:
    rid = new_report(rep, "executive")
    vid = generate(rep, rid)["id"]
    payload = (
        "{{ 7*7 }} {% for x in range(3) %}loop{% endfor %} <script>alert(1)</script> "
        "<img src=x onerror=alert(1)> <font color=red>f</font> ${7*7}"
    )
    rep.e.lead.patch(
        f"{rep.base}/{rid}/versions/{vid}",
        json={"executive_summary": payload, "auditor_conclusion": payload},
    )
    html = draft(rep, rid, vid, "html")
    assert html.status_code == 200
    assert "sandbox" in html.headers["content-security-policy"]
    body = html.text
    assert "<script>" not in body and "<img src=x" not in body
    assert "&lt;script&gt;" in body and "{{ 7*7 }}" in body and "looploop" not in body
    assert "49" not in body.split("<body", 1)[1].split("{{ 7*7 }}", 1)[0][-20:]
    pdf = draft(rep, rid, vid)
    assert pdf.status_code == 200
    txt = pdf_text(pdf.content)
    assert "{{ 7*7 }}" in txt and "<script>alert(1)</script>" in txt


def test_pdf_metadata_is_generic(rep: Rep) -> None:
    rid = new_report(rep)
    vid = generate(rep, rid)["id"]
    pdf = draft(rep, rid, vid).content
    meta = PdfReader(io.BytesIO(pdf)).metadata
    assert meta is not None
    values = " ".join(str(v) for v in meta.values())
    for secret in ("Acme", "acme", "Audit Firm", rep.e.lead.user.email, rep.audit_id):
        assert secret not in values
    assert meta.get("/Title") == "CYBERAUDIT PRO report"
    # No embedded files, no JavaScript actions.
    assert b"/JavaScript" not in pdf and b"/EmbeddedFile" not in pdf and b"/Launch" not in pdf


def test_unknown_section_rejected_and_mandatory_kept(rep: Rep) -> None:
    rid = new_report(rep)
    r = rep.e.lead.post(f"{rep.base}/{rid}/versions", json={"sections": ["nope"]})
    assert r.status_code == 422 and r.json()["error"]["code"] == "report.unknown_section"
    v = generate(rep, rid, sections=["assets"])
    assert set(v["sections"]) == {"identification", "assets", "unconfirmed", "tech_limitations"}


def test_draft_render_is_marked_and_english(rep: Rep) -> None:
    rid = new_report(rep, "compliance")
    vid = generate(rep, rid, language="en")["id"]
    txt = pdf_text(draft(rep, rid, vid).content)
    assert "DRAFT" in txt and "Compliance report" in txt
    assert "not a certification" in txt.lower() or "certification" in txt.lower()
    # ISO/NIS2 frameworks from the approved scope are present but not assessed.
    assert "NOT_ASSESSED" in txt


def test_evidence_annex_shows_provenance(rep: Rep) -> None:
    rid = new_report(rep, "evidence_annex")
    vid = generate(rep, rid)["id"]
    snap = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}/snapshot").json()
    ev = snap["evidence"][0]
    txt = pdf_text(draft(rep, rid, vid).content)
    flat = txt.replace("\n", "")
    assert ev["sha256"] in flat and ev["id"] in flat


# --------------------------------------------------------------------------- compliance


def test_compliance_assessment_rules(rep: Rep, db: Session) -> None:
    url = f"/audits/{rep.audit_id}/compliance/assessments"
    ok = {
        "framework": "iso_27001",
        "control_id": "A.8.24",
        "status": "NON_COMPLIANT",
        "justification": "Weak key and expired certificate on the portal.",
        "recommendation": "Replace the certificate and the key.",
        "finding_refs": [{"type": "finding", "id": rep.findings["tls.cert_expired"]["id"]}],
    }
    r = rep.e.lead.post(url, json=ok)
    assert r.status_code == 201, r.text
    assert r.json()["catalog_version"] and r.json()["framework_version"] == "2022 (Annex A)"
    bad = [
        ({**ok, "framework": "iso_9001"}, "compliance.unknown_framework"),
        ({**ok, "control_id": "A.99.1"}, "compliance.unknown_control"),
        ({**ok, "status": "NOT_APPLICABLE"}, "compliance.applicability_mismatch"),
        ({**ok, "applicable": False}, "compliance.applicability_mismatch"),
        (
            {
                **ok,
                "finding_refs": [{"type": "finding", "id": "00000000-0000-0000-0000-000000000001"}],
            },
            "compliance.invalid_reference",
        ),
    ]
    for body, code in bad:
        resp = rep.e.lead.post(url, json=body)
        assert resp.status_code == 422 and resp.json()["error"]["code"] == code, body
    na = {
        **ok,
        "control_id": "A.7.4",
        "applicable": False,
        "status": "NOT_APPLICABLE",
        "finding_refs": [],
        "justification": "No physical premises within the audit scope.",
    }
    assert rep.e.lead.post(url, json=na).status_code == 201
    assert rep.e.client_admin.post(url, json=ok).status_code == 403
    assert rep.e.client_admin.get(url).status_code == 404
    hist = rep.e.lead.get(url).json()
    assert len(hist) == 2
    # Report shows the assessment and the not-applicable control with its reason.
    rid = new_report(rep, "compliance")
    vid = generate(rep, rid)["id"]
    snap = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}/snapshot").json()
    iso = next(f for f in snap["compliance"]["frameworks"] if f["key"] == "iso_27001")
    ctl = {c["id"]: c for c in iso["controls"]}
    assert ctl["A.8.24"]["status"] == "NON_COMPLIANT" and ctl["A.7.4"]["applicable"] is False
    assert ctl["A.5.1"]["status"] == "NOT_ASSESSED"
    assert iso["completeness"] == "INCOMPLETE" and iso["requires_human_interpretation"] is True
    # Assessments are append-only.
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("UPDATE compliance_assessments SET status = 'COMPLIANT'"))


def test_catalog_endpoint(rep: Rep) -> None:
    cat = rep.e.lead.get("/compliance/catalog").json()
    keys = {f["key"] for f in cat["frameworks"]}
    assert keys == {
        "iso_27001",
        "iso_27002",
        "nist_csf",
        "cis_controls",
        "owasp_asvs",
        "owasp_top10",
        "gdpr",
        "nis2",
    }
    assert all(f["source"].startswith("https://") for f in cat["frameworks"])


# --------------------------------------------------------------------------- engine


def test_transition_list_matches_migration() -> None:
    import importlib.util
    from pathlib import Path

    from app.core.reports import VERSION_TRANSITIONS

    path = next(Path("alembic/versions").glob("*_0008_sprint_06_audit_reporting.py"))
    spec = importlib.util.spec_from_file_location("m0008", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    expected = {f"{a.value}>{b.value}" for a, bs in VERSION_TRANSITIONS.items() for b in bs}
    assert set(mod.TRANSITION_PAIRS) == expected


def _ctx(data: dict[str, Any], lang: str, final: bool) -> Any:
    from app.services.reports import templates as tpl

    meta = {
        "report_id": "11111111-1111-1111-1111-111111111111",
        "number": 1,
        "version_id": "22222222-2222-2222-2222-222222222222",
        "previous_version_id": None,
        "reason": None,
        "status": "FINAL" if final else "DRAFT",
        "template_key": "technical",
        "template_version": 1,
        "risk_model_version": 2,
        "generated_at": "2026-12-11T10:00:00+00:00",
        "snapshot_sha256": "0" * 64,
        "author": "Ana Popescu",
        "auditor_reviewer": None,
        "approver": None,
    }
    texts = {"auditor_conclusion": "Șțăîâ ȘȚĂÎÂ — concluzie."}
    return tpl.Context(data, meta, texts, {}, lang, final)


def test_large_annex_malicious_filenames_and_determinism(rep: Rep) -> None:
    from app.services.reports import render as rnd
    from app.services.reports import templates as tpl

    rid = new_report(rep)
    vid = generate(rep, rid)["id"]
    data = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}/snapshot").json()
    assert data["documents"], "the authorization document is referenced"
    evil = "<img src=x onerror=alert(1)>{{7*7}}.pdf"
    data["documents"].append({**data["documents"][0], "filename": evil, "id": "evil"})
    base_ev = data["evidence"][0]
    data["evidence"] = [{**base_ev, "id": f"ev-{i:04d}"} for i in range(400)]
    template = tpl.TEMPLATES[("technical", 1)]
    for lang in ("ro", "en"):
        for final in (False, True):
            doc = tpl.build(template, _ctx(data, lang, final), template.section_keys())
            html = rnd.render_html(doc).decode()
            assert "<img src=x" not in html and "&lt;img src=x onerror=alert(1)&gt;" in html
            pdf = rnd.render_pdf(doc)
            assert pdf == rnd.render_pdf(doc)  # byte-for-byte reproducible
            reader = PdfReader(io.BytesIO(pdf))
            assert len(reader.pages) > 10
            text_ = "\n".join(p.extract_text() for p in reader.pages)
            assert "ev-0399" in text_.replace("\n", "")
            assert "Șțăîâ ȘȚĂÎÂ" in text_
            marked = ("CIORNĂ" if lang == "ro" else "DRAFT") in text_
            assert marked is (not final)
            last = reader.pages[-1].extract_text()
            assert f"{len(reader.pages)}" in last  # "page N of N" footer
    # Uploaded document content is never embedded, only metadata and hash.
    from tests.test_documents_av import PDF

    assert PDF[:200] not in pdf


def test_generation_logs_carry_no_report_content(rep: Rep, caplog) -> None:  # type: ignore[no-untyped-def]
    import logging

    caplog.set_level(logging.DEBUG)
    rid = new_report(rep, "executive")
    vid = generate(rep, rid)["id"]
    secret = "Confidential-finding-text-7f3a"
    rep.e.lead.patch(f"{rep.base}/{rid}/versions/{vid}", json={"executive_summary": secret})
    draft(rep, rid, vid, "pdf")
    draft(rep, rid, vid, "html")
    assert secret not in caplog.text
    assert rep.e.client_admin.user.email not in caplog.text


def test_categories_never_promote_unconfirmed_items() -> None:
    from app.core.technical import EvidenceValidation, FindingStatus
    from app.core.vuln import VulnStatus
    from app.services.reports.snapshot import (
        evidence_category,
        finding_category,
        match_category,
    )

    assert finding_category(FindingStatus.DETECTED) == "unconfirmed"
    assert finding_category(FindingStatus.NEEDS_REVIEW) == "unconfirmed"
    assert finding_category(FindingStatus.REOPENED) == "unconfirmed"
    assert finding_category(FindingStatus.REJECTED) == "false_positive"
    for s in (VulnStatus.POTENTIAL_MATCH, VulnStatus.REQUIRES_REVIEW, VulnStatus.DETECTED):
        assert match_category(s) == "unconfirmed"
    assert evidence_category(EvidenceValidation.RECEIVED) == "unconfirmed"


def test_every_report_label_exists_in_both_languages() -> None:
    from app.services.reports.i18n import TEXT

    missing = [k for k, v in TEXT.items() if not v.get("ro") or not v.get("en")]
    assert missing == []
