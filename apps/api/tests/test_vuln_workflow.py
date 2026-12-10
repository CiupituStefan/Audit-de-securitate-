"""Sprint 05 §17 E/F — vulnerability workflow, exceptions, remediation and security.

Global CVE data is ingested from the real versioned fixtures through the feed service
(MockTransport, see tests/vuln_helpers.py); everything else goes through the HTTP API.
"""

from __future__ import annotations

from datetime import date, timedelta
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.rbac import OrganizationKind, Role
from app.core.vuln import VulnStatus
from app.models import AuditTeamMember
from app.models.vulnerability import RiskAssessment, VulnerabilityMatch
from app.services.vuln import feeds
from app.services.vuln.workflow import exception_maintenance
from tests.conftest import API, LoggedIn
from tests.test_audits import Engagement, create_audit, eng, link, make_asset, privileged  # noqa: F401
from tests.test_documents_av import PDF
from tests.vuln_helpers import Recorder, json_response, load, nvd_single

HTTPD_CPE = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"


def put(s: LoggedIn, path: str, **kw: Any):  # type: ignore[no-untyped-def]
    return s.client.put(f"{API}{path}", headers=s.headers(), **kw)


def ingest(db: Session) -> None:
    feeds.sync_nvd(
        db,
        mode="cve",
        cve_id="CVE-2021-41773",
        client=Recorder(nvd_single("nvd_cve_2021_41773.json")).client(),
    )
    feeds.sync_kev(
        db, client=Recorder(lambda _r: json_response(load("cisa_kev_subset.json"))).client()
    )
    feeds.sync_epss(db, client=Recorder(lambda _r: json_response(load("epss_batch.json"))).client())


class Env:
    def __init__(
        self, e: Engagement, audit_id: str, asset: dict[str, Any], software: dict[str, Any]
    ):
        self.e, self.audit_id, self.asset, self.software = e, audit_id, asset, software

    @property
    def base(self) -> str:
        return f"/audits/{self.audit_id}/vulnerabilities"

    def correlate(self) -> dict[str, Any]:
        r = self.e.lead.post(f"{self.base}/correlate")
        assert r.status_code == 200, r.text
        return r.json()

    def only_match(self) -> dict[str, Any]:
        r = self.e.lead.get(self.base)
        assert r.status_code == 200, r.text
        items = r.json()["items"]
        assert len(items) == 1, items
        return items[0]


def add_software(s: LoggedIn, org_id: Any, asset_id: str, **over: Any) -> dict[str, Any]:
    body = {
        "vendor": "Apache",
        "product": "HTTP Server",
        "version": "2.4.49",
        "cpe": HTTPD_CPE,
        "source": "client_document",
        "evidence_note": "Server inventory export",
    }
    body.update(over)
    r = s.post(f"/organizations/{org_id}/assets/{asset_id}/software", json=body)
    assert r.status_code == 201, r.text
    return r.json()


@pytest.fixture
def env(eng: Engagement, db: Session) -> Env:  # noqa: F811
    ingest(db)
    audit = create_audit(eng)
    asset = make_asset(eng.lead, eng.client, audit_id=audit["id"])
    software = add_software(eng.lead, eng.client.id, asset["id"])
    return Env(eng, audit["id"], asset, software)


def confirm(env: Env, match_id: str) -> None:
    r = env.e.lead.post(
        f"{env.base}/{match_id}/decision",
        json={"status": "CONFIRMED", "note": "Version verified on the host."},
    )
    assert r.status_code == 200, r.text


def to_ready_for_retest(env: Env) -> str:
    env.correlate()
    mid = env.only_match()["id"]
    confirm(env, mid)
    assert env.e.lead.post(f"{env.base}/{mid}/assessments", json={}).status_code == 201
    r = env.e.lead.post(
        f"{env.base}/{mid}/remediation",
        json={"recommendation": "Upgrade Apache httpd to 2.4.51 or later."},
    )
    assert r.status_code == 201, r.text
    r = env.e.client_admin.post(
        f"{env.base}/{mid}/remediation/progress",
        json={"status": "DECLARED_FIXED", "note": "Upgraded to 2.4.58."},
    )
    assert r.status_code == 200, r.text
    return str(mid)


# --------------------------------------------------------------------------- workflow (§17 E)


def test_correlation_proposes_without_confirming(env: Env) -> None:
    result = env.correlate()
    assert result["created"] == 1 and result["rule_version"] == "cpe-version-rule/1"
    m = env.only_match()
    # Declared CPE, client document: a potential match only, never auto-confirmed.
    assert m["match_class"] == "POTENTIAL_MATCH" and m["status"] == "POTENTIAL_MATCH"
    assert m["cve_id"] == "CVE-2021-41773" and m["kev_listed"] is True
    assert m["cvss_base_score"] == "9.8"
    detail = env.e.lead.get(f"{env.base}/{m['id']}").json()
    assert detail["evidence"]["software"]["source"] == "client_document"
    assert detail["evidence"]["evaluations"][0]["outcome"] == "affected"
    assert detail["events"][0]["kind"] == "correlated"
    # Re-running is idempotent.
    assert env.correlate()["unchanged"] == 1


def test_verified_software_gives_confirmed_match_still_detected(env: Env) -> None:
    sw = env.software
    asset_base = f"/organizations/{env.e.client.id}/assets/{env.asset['id']}"
    path = f"{asset_base}/software/{sw['id']}/verification"
    r = env.e.lead.post(
        path,
        json={
            "cpe_verified": True,
            "version_verified": True,
            "method": "Checked httpd -v output during the visit.",
        },
    )
    assert r.status_code == 200, r.text
    env.correlate()
    m = env.only_match()
    assert m["match_class"] == "CONFIRMED_MATCH" and m["status"] == "DETECTED"


def test_ambiguous_version_requires_review(eng: Engagement, db: Session) -> None:  # noqa: F811
    ingest(db)
    audit = create_audit(eng)
    asset = make_asset(eng.lead, eng.client, audit_id=audit["id"])
    add_software(eng.lead, eng.client.id, asset["id"], version="2.4")
    r = eng.lead.post(f"/audits/{audit['id']}/vulnerabilities/correlate")
    assert r.json()["created"] == 1
    m = eng.lead.get(f"/audits/{audit['id']}/vulnerabilities").json()["items"][0]
    assert m["match_class"] == "VERSION_AMBIGUOUS" and m["status"] == "REQUIRES_REVIEW"


def test_not_affected_version_creates_nothing(eng: Engagement, db: Session) -> None:  # noqa: F811
    ingest(db)
    audit = create_audit(eng)
    asset = make_asset(eng.lead, eng.client, audit_id=audit["id"])
    add_software(
        eng.lead,
        eng.client.id,
        asset["id"],
        version="2.4.58",
        cpe="cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*",
    )
    r = eng.lead.post(f"/audits/{audit['id']}/vulnerabilities/correlate").json()
    assert r["created"] == 0 and r["not_affected"] == 1


def test_decision_requires_justification_and_valid_transition(env: Env) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    r = env.e.lead.post(f"{env.base}/{mid}/decision", json={"status": "CONFIRMED", "note": ""})
    assert r.status_code == 422
    r = env.e.lead.post(f"{env.base}/{mid}/decision", json={"status": "CLOSED", "note": "x" * 5})
    assert r.status_code == 422  # not a reviewer decision at all
    r = env.e.lead.post(f"{env.base}/{mid}/assessments", json={})
    assert r.status_code == 409 and r.json()["error"]["code"] == "vuln.not_confirmed"


def test_false_positive_and_reopen(env: Env) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    r = env.e.lead.post(
        f"{env.base}/{mid}/decision",
        json={"status": "FALSE_POSITIVE", "note": "Module mod_cgi not loaded; path not reachable."},
    )
    assert r.status_code == 200 and r.json()["status"] == "FALSE_POSITIVE"
    r = env.e.lead.post(
        f"{env.base}/{mid}/decision",
        json={"status": "CONFIRMED", "note": "Direct confirm is not allowed."},
    )
    assert r.status_code == 409
    r = env.e.lead.post(
        f"{env.base}/{mid}/decision",
        json={"status": "REQUIRES_REVIEW", "note": "New information from the client."},
    )
    assert r.status_code == 200 and r.json()["status"] == "REQUIRES_REVIEW"


def test_client_sees_only_confirmed(env: Env) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    assert env.e.client_admin.get(env.base).json()["total"] == 0
    assert env.e.client_admin.get(f"{env.base}/{mid}").status_code == 404
    confirm(env, mid)
    assert env.e.client_admin.get(env.base).json()["total"] == 1
    detail = env.e.client_admin.get(f"{env.base}/{mid}").json()
    assert detail["suggested_findings"] == []


def test_full_lifecycle_with_history(env: Env, db: Session) -> None:
    mid = to_ready_for_retest(env)
    lead = env.e.lead
    # A FIXED retest needs evidence.
    r = lead.post(
        f"{env.base}/{mid}/retests",
        json={"result": "FIXED", "method": "document_review", "note": "Looks fixed."},
    )
    assert r.status_code == 422 and r.json()["error"]["code"] == "vuln.retest_evidence_required"
    # Client uploads evidence (scanned by the AV pipeline before it can be cited).
    r = env.e.client_admin.post(
        f"{env.base}/{mid}/documents",
        files={"file": ("httpd-version.pdf", PDF, "application/pdf")},
        data={"description": "httpd -v after upgrade"},
    )
    assert r.status_code == 201, r.text
    doc = r.json()
    assert doc["scan_status"] == "clean"
    r = lead.post(
        f"{env.base}/{mid}/retests",
        json={
            "result": "FIXED",
            "method": "document_review",
            "note": "Version 2.4.58 shown in evidence.",
            "document_ids": [doc["id"]],
        },
    )
    assert r.status_code == 201, r.text
    # Closing is a separate auditor action.
    r = lead.post(f"{env.base}/{mid}/close", json={"note": "Fix verified by retest."})
    assert r.status_code == 200 and r.json()["status"] == "CLOSED"
    detail = r.json()
    kinds = [e["kind"] for e in detail["events"]]
    assert kinds == [
        "correlated",
        "decision",
        "assessed",
        "remediation_required",
        "declared_fixed",
        "retest",
        "closed",
    ]
    assert detail["remediation"]["status"] == "VERIFIED_FIXED"
    assert detail["assessments"][0]["engine_version"].startswith("cyberaudit-risk/1")
    # Downloadable by both sides once clean.
    r = env.e.client_admin.get(f"{env.base}/{mid}/documents/{doc['id']}/download")
    assert r.status_code == 200 and r.content == PDF


def test_failed_retest_goes_back_to_remediation(env: Env) -> None:
    mid = to_ready_for_retest(env)
    r = env.e.lead.post(
        f"{env.base}/{mid}/retests",
        json={
            "result": "NOT_FIXED",
            "method": "manual_verification",
            "note": "Banner still reports 2.4.49.",
        },
    )
    assert r.status_code == 201
    detail = env.e.lead.get(f"{env.base}/{mid}").json()
    assert (
        detail["status"] == "REMEDIATION_REQUIRED"
        and detail["remediation"]["status"] == "NOT_FIXED"
    )


def test_version_change_never_closes(env: Env) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    confirm(env, mid)
    path = (
        f"/organizations/{env.e.client.id}/assets/{env.asset['id']}/software/{env.software['id']}"
    )
    r = env.e.client_admin.patch(
        path, json={"version": "2.4.58", "justification": "Patched last week."}
    )
    assert r.status_code == 200, r.text
    m = env.e.lead.get(f"{env.base}/{mid}").json()
    assert m["status"] == "CONFIRMED" and m["needs_review"] is True
    assert m["needs_review_reason"] == "version_changed"
    # A re-correlation flags, it still does not close.
    env.correlate()
    m = env.e.lead.get(f"{env.base}/{mid}").json()
    assert m["status"] == "CONFIRMED"
    queue = env.e.lead.get(f"{env.base}/queue").json()
    assert queue["total"] == 1


def test_priority_override_requires_justification(env: Env) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    confirm(env, mid)
    a = env.e.lead.post(f"{env.base}/{mid}/assessments", json={}).json()
    assert a["level"] == "CRITICAL"  # KEV + 9.8
    r = env.e.lead.post(
        f"{env.base}/{mid}/remediation", json={"recommendation": "Upgrade.", "priority": "P4"}
    )
    assert r.status_code == 422
    r = env.e.lead.post(
        f"{env.base}/{mid}/remediation",
        json={
            "recommendation": "Upgrade.",
            "priority": "P4",
            "justification": "Host is being decommissioned this week.",
        },
    )
    assert r.status_code == 201 and r.json()["priority_basis"]["overridden"] is True


def test_risk_assessment_reflects_business_context(env: Env) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    confirm(env, mid)
    preview = env.e.lead.get(f"{env.base}/{mid}/risk-preview").json()
    assert "exposure" in preview["missing"] and preview["inputs"]["kev_listed"] is True
    ctx = {
        "exposure": "internet_facing",
        "operational_impact": "critical",
        "financial_impact": "high",
        "availability_impact": "high",
        "data_sensitivity": "high",
        "confidentiality_impact": "high",
        "integrity_impact": "high",
        "continuity_importance": "critical",
        "justification": "Public customer portal.",
    }
    r = put(
        env.e.client_admin,
        f"/organizations/{env.e.client.id}/assets/{env.asset['id']}/business-context",
        json=ctx,
    )
    assert r.status_code == 200, r.text
    hist = env.e.lead.get(
        f"/organizations/{env.e.client.id}/assets/{env.asset['id']}/criticality-history"
    ).json()
    assert hist[0]["current"]["exposure"] == "internet_facing"
    preview = env.e.lead.get(f"{env.base}/{mid}/risk-preview").json()
    assert "exposure" not in preview["missing"] and preview["level"] == "CRITICAL"


# --------------------------------------------------------------------------- exceptions


def exc_body(**over: Any) -> dict[str, Any]:
    today = date.today()
    body = {
        "kind": "compensating_control",
        "reason": "WAF rule blocks the traversal path.",
        "compensating_controls": "ModSecurity CRS 942/930 rules in blocking mode.",
        "responsible_name": "Ana Pop",
        "starts_on": str(today),
        "expires_on": str(today + timedelta(days=60)),
        "review_every_days": 30,
    }
    body.update(over)
    return body


def test_exception_four_eyes_and_effect(env: Env, privileged: Any) -> None:  # noqa: F811
    env.correlate()
    mid = env.only_match()["id"]
    confirm(env, mid)
    before = env.e.lead.get(f"{env.base}/{mid}/risk-preview").json()
    r = env.e.client_admin.post(f"{env.base}/{mid}/exceptions", json=exc_body())
    assert r.status_code == 201, r.text
    exc = r.json()
    assert exc["status"] == "PENDING"
    # The requester cannot approve their own exception.
    r = env.e.client_admin.post(
        f"{env.base}/exceptions/{exc['id']}/decision",
        json={"approve": True, "note": "Approved by me."},
    )
    assert r.status_code == 403 and r.json()["error"]["code"] == "vuln.exception_self_approval"
    # Providers never approve client risk.
    r = env.e.lead.post(
        f"{env.base}/exceptions/{exc['id']}/decision", json={"approve": True, "note": "Approved."}
    )
    assert r.status_code == 403
    second = privileged(env.e.client, Role.CLIENT_ADMIN)
    r = second.post(
        f"{env.base}/exceptions/{exc['id']}/decision",
        json={"approve": True, "note": "Controls verified in the WAF console."},
    )
    assert r.status_code == 200 and r.json()["status"] == "ACTIVE"
    after = env.e.lead.get(f"{env.base}/{mid}/risk-preview").json()
    assert after["inputs"]["compensating_control_exception"] == exc["id"]
    comp = next(f for f in after["factors"] if f["name"] == "compensating_control")
    assert comp["factor"] == "0.8"
    assert before["inputs"]["compensating_control_exception"] is None


def test_exception_validation(env: Env) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    r = env.e.client_admin.post(f"{env.base}/{mid}/exceptions", json=exc_body())
    assert r.status_code == 404  # not confirmed: invisible to the client
    confirm(env, mid)
    today = date.today()
    r = env.e.client_admin.post(
        f"{env.base}/{mid}/exceptions", json=exc_body(expires_on=str(today + timedelta(days=400)))
    )
    assert r.status_code == 422 and r.json()["error"]["code"] == "vuln.exception_too_long"
    r = env.e.client_admin.post(
        f"{env.base}/{mid}/exceptions", json=exc_body(compensating_controls=None)
    )
    assert r.status_code == 422
    r = env.e.client_admin.post(
        f"{env.base}/{mid}/exceptions", json=exc_body(expires_on=str(today - timedelta(days=1)))
    )
    assert r.status_code == 422


def test_exception_expiry_returns_to_review(env: Env, privileged: Any, db: Session) -> None:  # noqa: F811
    env.correlate()
    mid = env.only_match()["id"]
    confirm(env, mid)
    exc = env.e.client_admin.post(
        f"{env.base}/{mid}/exceptions",
        json=exc_body(kind="risk_acceptance", compensating_controls=None),
    ).json()
    second = privileged(env.e.client, Role.CLIENT_ADMIN)
    second.post(
        f"{env.base}/exceptions/{exc['id']}/decision", json={"approve": True, "note": "Accepted."}
    )
    result = exception_maintenance(db, today=date.today() + timedelta(days=61))
    db.commit()
    assert result["expired"] == 1
    m = env.e.lead.get(f"{env.base}/{mid}").json()
    assert m["exceptions"][0]["status"] == "EXPIRED"
    assert m["needs_review"] is True and m["needs_review_reason"] == "exception_expired"
    assert "exception_expired" in [e["kind"] for e in m["events"]]


def test_four_eyes_enforced_by_database(env: Env, db: Session) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    confirm(env, mid)
    exc = env.e.client_admin.post(f"{env.base}/{mid}/exceptions", json=exc_body()).json()
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(
            text(
                "UPDATE vulnerability_exceptions "
                "SET approved_by_user_id = requested_by_user_id WHERE id = :i"
            ),
            {"i": exc["id"]},
        )


# --------------------------------------------------------------------------- security (§17 F)


def test_cross_tenant_access_is_404(env: Env, make_org: Any, privileged: Any, db: Session) -> None:  # noqa: F811
    env.correlate()
    mid = env.only_match()["id"]
    confirm(env, mid)
    other_client = make_org(OrganizationKind.CLIENT)
    other_admin = privileged(other_client, Role.CLIENT_ADMIN)
    other_provider = make_org(OrganizationKind.PROVIDER)
    link(db, other_provider, env.e.client)
    other_lead = privileged(other_provider, Role.LEAD_AUDITOR)
    for s in (other_admin, other_lead):
        assert s.get(env.base).status_code == 404
        assert s.get(f"{env.base}/{mid}").status_code == 404
        assert (
            s.post(
                f"{env.base}/{mid}/decision", json={"status": "FALSE_POSITIVE", "note": "xxxx"}
            ).status_code
            == 404
        )
    # Linked provider of the same client, other firm: no data from this firm's audit.
    dash = other_lead.get(f"/organizations/{env.e.client.id}/vulnerability-dashboard").json()
    assert dash["audits"] == 0 and dash["total_matches"] == 0
    assert (
        other_admin.get(f"/organizations/{env.e.client.id}/vulnerability-dashboard").status_code
        == 404
    )


def test_id_manipulation_across_audits(env: Env, db: Session) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    other_audit = create_audit(env.e, title="Second audit")
    path = f"/audits/{other_audit['id']}/vulnerabilities/{mid}"
    assert env.e.lead.get(path).status_code == 404
    assert (
        env.e.lead.post(
            f"{path}/decision", json={"status": "CONFIRMED", "note": "xxxx"}
        ).status_code
        == 404
    )


def test_rbac_roles(env: Env, db: Session) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    # Organisation auditor outside the audit team: no decision rights.
    r = env.e.auditor.post(
        f"{env.base}/{mid}/decision", json={"status": "CONFIRMED", "note": "xxxx"}
    )
    assert r.status_code == 403
    db.add(
        AuditTeamMember(
            audit_id=env.audit_id,
            user_id=env.e.auditor.user.id,
            role="auditor",
            added_by_user_id=env.e.lead.user.id,
        )
    )
    db.commit()
    r = env.e.auditor.post(
        f"{env.base}/{mid}/decision", json={"status": "CONFIRMED", "note": "Verified."}
    )
    assert r.status_code == 200
    # Clients never decide; read-only client users never remediate.
    assert (
        env.e.client_admin.post(
            f"{env.base}/{mid}/decision", json={"status": "FALSE_POSITIVE", "note": "xxxx"}
        ).status_code
        == 403
    )
    assert env.e.client_admin.post(f"{env.base}/correlate").status_code == 403
    r = env.e.client_user.post(
        f"{env.base}/{mid}/remediation/progress",
        json={"status": "IN_PROGRESS", "note": "Working on it."},
    )
    assert r.status_code == 403
    # Providers cannot act as the client.
    r = env.e.lead.post(
        f"{env.base}/{mid}/remediation/progress",
        json={"status": "IN_PROGRESS", "note": "Working on it."},
    )
    assert r.status_code == 403


def test_unauthorised_evidence_access(env: Env, make_org: Any, privileged: Any) -> None:  # noqa: F811
    env.correlate()
    mid = env.only_match()["id"]
    # Auditor uploads evidence before confirmation: invisible to the client.
    r = env.e.lead.post(
        f"{env.base}/{mid}/documents", files={"file": ("notes.pdf", PDF, "application/pdf")}
    )
    assert r.status_code == 201
    doc_id = r.json()["id"]
    assert (
        env.e.client_admin.get(f"{env.base}/{mid}/documents/{doc_id}/download").status_code == 404
    )
    other = privileged(make_org(OrganizationKind.CLIENT), Role.CLIENT_ADMIN)
    assert other.get(f"{env.base}/{mid}/documents/{doc_id}/download").status_code == 404
    assert env.e.lead.get(f"{env.base}/{mid}/documents/{doc_id}/download").status_code == 200


def test_historical_assessment_cannot_be_modified(env: Env, db: Session) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    confirm(env, mid)
    aid = env.e.lead.post(f"{env.base}/{mid}/assessments", json={"note": "Initial"}).json()["id"]
    for stmt in (
        "UPDATE risk_assessments SET score = 1.0, level = 'LOW' WHERE id = :i",
        "DELETE FROM risk_assessments WHERE id = :i",
    ):
        with pytest.raises(DBAPIError), db.begin_nested():
            db.execute(text(stmt), {"i": aid})
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(
            text("UPDATE vulnerability_match_events SET note = 'edited' WHERE match_id = :m"),
            {"m": mid},
        )
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("UPDATE risk_models SET config = '{}'::jsonb WHERE version = 1"))
    row = db.get(RiskAssessment, aid)
    assert row is not None and row.auditor_note == "Initial"
    # A re-assessment is a new row; the old one stays.
    assert env.e.lead.post(f"{env.base}/{mid}/assessments", json={}).status_code == 201
    assert len(db.scalars(select(RiskAssessment).where(RiskAssessment.match_id == mid)).all()) == 2


def test_tenant_id_from_client_is_rejected(env: Env) -> None:
    r = env.e.client_admin.post(
        f"/organizations/{env.e.client.id}/assets/{env.asset['id']}/software",
        json={
            "product": "nginx",
            "version": "1.25.3",
            "source": "client_declared",
            "organization_id": "00000000-0000-0000-0000-000000000000",
        },
    )
    assert r.status_code == 422


def test_client_cannot_claim_auditor_verified(env: Env) -> None:
    r = env.e.client_admin.post(
        f"/organizations/{env.e.client.id}/assets/{env.asset['id']}/software",
        json={"product": "nginx", "version": "1.25.3", "source": "auditor_verified"},
    )
    assert r.status_code == 403


def test_sync_admin_only(env: Env, privileged: Any, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    for s in (env.e.lead, env.e.client_admin):
        assert (
            s.post("/admin/vulnerability-feeds/sync", json={"source": "cisa_kev"}).status_code
            == 403
        )
        assert s.get("/admin/vulnerability-feeds/runs").status_code == 403
        assert s.post("/admin/risk-models", json={}).status_code in (403, 422)
    admin = privileged(None, None, platform_admin=True)
    queued: list[tuple[Any, ...]] = []
    import app.worker as worker

    monkeypatch.setattr(worker.vuln_manual_sync, "delay", lambda *a: queued.append(a))
    r = admin.post(
        "/admin/vulnerability-feeds/sync",
        json={"source": "nvd", "mode": "cve", "cve_id": "CVE-2021-44228"},
    )
    assert r.status_code == 202, r.text
    assert queued[0][0] == "nvd" and queued[0][1]["cve_id"] == "CVE-2021-44228"
    runs = admin.get("/admin/vulnerability-feeds/runs").json()
    assert runs["total"] >= 3 and all("error_detail" not in run for run in runs["items"])


def test_risk_model_versioning(privileged: Any) -> None:  # noqa: F811
    from app.services.vuln.model_v1 import RISK_MODEL_V1

    admin = privileged(None, None, platform_admin=True)
    r = admin.post(
        "/admin/risk-models",
        json={
            "name": "v2",
            "rationale": "x" * 25,
            "config": {**RISK_MODEL_V1, "compensating_control": 7},
        },
    )
    assert r.status_code == 422
    r = admin.post(
        "/admin/risk-models",
        json={
            "name": "Tighter KEV floor",
            "rationale": "Board decision 2026-12; documented.",
            "config": {**RISK_MODEL_V1, "kev_floor": "CRITICAL"},
        },
    )
    assert r.status_code == 201 and r.json()["is_active"] is False
    version = r.json()["version"]
    r = admin.post(f"/admin/risk-models/{version}/activate")
    assert r.status_code == 200 and r.json()["is_active"] is True
    models = {m["version"]: m for m in admin.get("/admin/risk-models").json()}
    assert models[1]["is_active"] is False and models[1]["config"] == RISK_MODEL_V1


# --- global data & dashboard


def test_cve_search_and_details(env: Env) -> None:
    s = env.e.client_user
    page = s.get("/vulnerabilities", params={"kev": "true"}).json()
    assert {v["cve_id"] for v in page["items"]} >= {"CVE-2021-41773", "CVE-2021-44228"}
    unknown = s.get("/vulnerabilities", params={"cvss_known": "false"}).json()
    assert all(v["cvss_base_score"] is None for v in unknown["items"])
    d = s.get("/vulnerabilities/CVE-2021-41773").json()
    assert d["has_nvd_record"] and d["kev_listed"] and d["epss_score"] == "0.999920000"
    assert {m["validation"] for m in d["metrics"]} == {"valid"}
    assert s.get("/vulnerabilities/CVE-1999-0001").status_code == 404
    status_ = {f["source"]: f for f in s.get("/vulnerabilities/sync/status").json()}
    # Only a targeted single-CVE fetch ran: the NVD dataset as a whole is not "fresh".
    assert (
        status_["nvd"]["freshness"] == "never_synced"
        and status_["cisa_kev"]["freshness"] == "fresh"
        and status_["cisa_kev"]["dataset_version"] == "2026.12.09"
    )


def test_dashboard_marks_incomplete_data(env: Env) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    dash = env.e.lead.get(f"{env.base}/dashboard").json()
    assert dash["complete"] is False and "undecided_matches" in dash["incomplete_reasons"]
    assert dash["review_queue"] == 1
    confirm(env, mid)
    dash = env.e.client_admin.get(
        f"/organizations/{env.e.client.id}/vulnerability-dashboard"
    ).json()
    assert dash["scope"] == "organization" and dash["total_matches"] == 1
    assert "unassessed_confirmed_matches" in dash["incomplete_reasons"]
    assert dash["review_queue"] == 0  # client view never shows the provider queue


def test_audit_log_written(env: Env, db: Session) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    confirm(env, mid)
    actions = set(
        db.scalars(
            text("SELECT action FROM audit_events WHERE details->>'audit_id' = :a"),
            {"a": env.audit_id},
        )
    )
    assert {"vuln.correlate", "vuln.decision"} <= actions


def test_rejected_cve_flags_existing_match(env: Env, db: Session) -> None:
    env.correlate()
    mid = env.only_match()["id"]
    changed = load("nvd_cve_2021_41773.json")
    changed["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    feeds.sync_nvd(
        db,
        mode="cve",
        cve_id="CVE-2021-41773",
        client=Recorder(lambda _r: json_response(changed)).client(),
    )
    m = db.get(VulnerabilityMatch, mid)
    assert m is not None and m.needs_review and m.needs_review_reason == "cve_rejected"
    assert m.status == VulnStatus.POTENTIAL_MATCH  # nothing decided automatically
