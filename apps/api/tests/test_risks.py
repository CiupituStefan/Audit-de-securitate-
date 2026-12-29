"""Sprint 09 — organisational risk register: methodology grammar and freeze, register,
risks, ratings from the frozen matrix, sources that never decide, four-eyes acceptance,
client updates, isolation, report sections, dashboards and reminders.

Synthetic data only. Everything goes through the HTTP API except the pure grammar
checks, the report rendering, the maintenance job and the database-level checks.
"""

from __future__ import annotations

import copy
from datetime import date, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.rbac import OrganizationKind, Role
from app.core.risks import MethodologyError, heat_map, level_of, needs_approval
from app.core.risks import validate_methodology as validate
from app.models import (
    Audit,
    AuditRisk,
    ComplianceAssessment,
    Notification,
    RiskMethodologyVersion,
    RiskRating,
)
from app.services.operations import maintenance
from app.services.reports import templates as rtpl
from app.services.reports.render import render_html
from app.services.risks import methodologies as meth
from app.services.risks import register as reg_svc
from tests.conftest import API, LoggedIn
from tests.test_audits import Engagement, create_audit, eng, make_asset, privileged  # noqa: F401

today = date.today  # at the time of use: a run may cross midnight


def code(r: Any) -> str:
    return str(r.json()["error"]["code"])


def bad(defn: Any) -> tuple[str, str]:
    with pytest.raises(MethodologyError) as e:
        validate(defn)
    return e.value.code, e.value.where


# --------------------------------------------------------------------------- grammar


def test_starter_methodology_is_valid_and_matrix_lookup_is_exact() -> None:
    d = meth.starter_definition()
    validate(d)
    assert level_of(d, 1, 1) == "low" and level_of(d, 5, 5) == "critical"
    assert level_of(d, 3, 4) == "high" and level_of(d, 4, 1) == "medium"
    assert d["acceptance_threshold"] == "medium"
    assert not needs_approval(d, "medium") and needs_approval(d, "high")
    for li, ii in ((0, 1), (6, 1), (1, 0), (1, 6)):
        with pytest.raises(ValueError):
            level_of(d, li, ii)
    with pytest.raises(ValueError):
        level_of(d, True, 1)  # type: ignore[arg-type]
    hm = heat_map(d, [(5, 5), (5, 5), (1, 2)])
    assert hm[4][4] == {"level": "critical", "count": 2} and hm[0][1]["count"] == 1
    # The starter cites no standard's text.
    assert "ISO" not in str(d) and "27005" not in str(d)


def test_methodology_validation_refuses_malformed_definitions() -> None:
    d = meth.starter_definition()
    assert bad([])[0] == "risk.invalid_methodology"
    assert bad({**d, "script": "x"})[0] == "risk.invalid_methodology"
    assert bad({**d, "title": {"ro": "x"}})[0] == "risk.invalid_text"
    assert bad({**d, "likelihood": d["likelihood"][:2]})[0] == "risk.invalid_scale"
    gap = copy.deepcopy(d)
    gap["impact"][1]["value"] = 7
    assert bad(gap) == ("risk.invalid_scale", "impact.2")
    short = copy.deepcopy(d)
    short["matrix"][2] = short["matrix"][2][:4]
    assert bad(short) == ("risk.invalid_matrix", "matrix.3")
    unknown = copy.deepcopy(d)
    unknown["matrix"][0][0] = "none"
    assert bad(unknown) == ("risk.invalid_matrix", "matrix.1.1")
    lower = copy.deepcopy(d)
    lower["matrix"][4][4] = "low"
    assert bad(lower)[0] == "risk.matrix_not_monotonic"
    dup = copy.deepcopy(d)
    dup["categories"].append(copy.deepcopy(dup["categories"][0]))
    assert bad(dup)[0] == "risk.invalid_categories"
    assert bad({**d, "categories": []})[0] == "risk.invalid_categories"
    assert bad({**d, "acceptance_threshold": "extreme"})[0] == "risk.invalid_threshold"


# --------------------------------------------------------------------------- helpers


def new_methodology(s: LoggedIn, org_id: Any, **body: Any) -> dict[str, Any]:
    r = s.post(
        f"/organizations/{org_id}/risk-methodologies",
        json={"name": "Firm methodology", "from_starter": True, **body},
    )
    assert r.status_code == 201, r.text
    return dict(r.json())


def draft_of(s: LoggedIn, m: dict[str, Any]) -> dict[str, Any]:
    v = next(v for v in m["versions"] if v["status"] == "DRAFT")
    return dict(s.get(f"/risk-methodologies/{m['id']}/versions/{v['id']}").json())


def publish(s: LoggedIn, m: dict[str, Any]) -> dict[str, Any]:
    v = draft_of(s, m)
    r = s.post(
        f"/risk-methodologies/{m['id']}/versions/{v['id']}/publish",
        json={"revision": v["revision"]},
    )
    assert r.status_code == 200, r.text
    return dict(r.json())


class Reg:
    def __init__(self, e: Engagement, aid: str, reviewer: LoggedIn, version: dict[str, Any]):
        self.e, self.aid, self.reviewer, self.version = e, aid, reviewer, version

    @property
    def base(self) -> str:
        return f"/audits/{self.aid}"

    def register(self, s: LoggedIn | None = None) -> Any:
        return (s or self.e.lead).get(f"{self.base}/risk-register")

    def risk(self, rid: str, s: LoggedIn | None = None) -> dict[str, Any]:
        r = (s or self.e.lead).get(f"{self.base}/risks/{rid}")
        assert r.status_code == 200, r.text
        return dict(r.json())

    def create(self, **body: Any) -> dict[str, Any]:
        r = self.e.lead.post(
            f"{self.base}/risks", json={"title": "Ransomware on file server", **body}
        )
        assert r.status_code == 201, r.text
        return dict(r.json())

    def rate(self, rid: str, kind: str, li: int, im: int, s: LoggedIn | None = None) -> Any:
        v = self.risk(rid)["version"]
        return (s or self.e.lead).post(
            f"{self.base}/risks/{rid}/ratings",
            json={
                "version": v,
                "kind": kind,
                "likelihood": li,
                "impact": im,
                "rationale": "Chosen after the interview.",
            },
        )

    def move(self, rid: str, status: str, note: str | None = None) -> Any:
        v = self.risk(rid)["version"]
        return self.e.lead.post(
            f"{self.base}/risks/{rid}/status", json={"version": v, "status": status, "note": note}
        )

    def patch(self, rid: str, **fields: Any) -> Any:
        v = self.risk(rid)["version"]
        return self.e.lead.patch(f"{self.base}/risks/{rid}", json={"version": v, **fields})


@pytest.fixture
def reg(eng: Engagement, privileged: Any) -> Reg:  # noqa: F811
    m = new_methodology(eng.lead, eng.provider.id)
    version = publish(eng.lead, m)
    aid = str(create_audit(eng)["id"])
    reviewer = privileged(eng.provider, Role.AUDITOR)
    r = eng.lead.post(
        f"/audits/{aid}/team", json={"user_id": str(reviewer.user.id), "role": "reviewer"}
    )
    assert r.status_code == 201, r.text
    r = eng.lead.post(
        f"/audits/{aid}/risk-register", json={"methodology_version_id": version["id"]}
    )
    assert r.status_code == 201, r.text
    return Reg(eng, aid, reviewer, version)


def share(rg: Reg) -> None:
    v = rg.register().json()["version"]
    r = rg.e.lead.post(f"{rg.base}/risk-register/share", json={"version": v})
    assert r.status_code == 200, r.text


# --------------------------------------------------------------------------- methodology


def test_methodology_versioning_publication_freeze_and_access(
    eng: Engagement,  # noqa: F811
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    m = new_methodology(eng.lead, eng.provider.id)
    v = draft_of(eng.lead, m)
    assert v["status"] == "DRAFT" and v["definition_sha256"] is None
    base = f"/risk-methodologies/{m['id']}/versions/{v['id']}"
    broken = copy.deepcopy(v["definition"])
    broken["matrix"][4][4] = "low"
    r = eng.lead.put(base, json={"revision": 1, "definition": broken})
    assert r.status_code == 422 and code(r) == "risk.matrix_not_monotonic"
    edited = copy.deepcopy(v["definition"])
    edited["acceptance_threshold"] = "low"
    r = eng.lead.put(base, json={"revision": 1, "definition": edited})
    assert r.status_code == 200 and r.json()["revision"] == 2
    assert eng.lead.put(base, json={"revision": 1, "definition": edited}).status_code == 409
    pub = publish(eng.lead, m)
    assert pub["status"] == "PUBLISHED" and len(pub["definition_sha256"]) == 64
    assert meth.definition_hash(pub["definition"]) == pub["definition_sha256"]
    r = eng.lead.put(base, json={"revision": 2, "definition": edited})
    assert r.status_code == 409 and code(r) == "risk.version_frozen"
    # The database refuses to change a published version, even for the migrator role.
    row = db.get(RiskMethodologyVersion, pub["id"])
    assert row is not None
    with pytest.raises(DBAPIError):
        db.execute(
            text("UPDATE risk_methodology_versions SET definition = '{}' WHERE id = :id"),
            {"id": pub["id"]},
        )
    db.rollback()
    with pytest.raises(DBAPIError):
        db.execute(text("DELETE FROM risk_methodology_versions WHERE id = :id"), {"id": pub["id"]})
    db.rollback()
    # New version copies the latest; only one draft at a time; retire keeps it readable.
    r = eng.lead.post(f"/risk-methodologies/{m['id']}/versions")
    assert r.status_code == 201 and r.json()["number"] == 2
    assert eng.lead.post(f"/risk-methodologies/{m['id']}/versions").status_code == 409
    r = eng.lead.post(f"{base}/retire")
    assert r.status_code == 200 and r.json()["status"] == "RETIRED"
    actions = [h["action"] for h in eng.lead.get(f"/risk-methodologies/{m['id']}/history").json()]
    assert actions == ["create", "save", "publish", "new_version", "retire"]
    # Access: client organisations and other providers see nothing; auditors cannot author.
    foreign = make_org(OrganizationKind.PROVIDER, name="Other firm")
    outsider = privileged(foreign, Role.LEAD_AUDITOR)
    assert outsider.get(f"/risk-methodologies/{m['id']}").status_code == 404
    assert outsider.get("/risk-methodologies").json() == []
    r = eng.auditor.post(
        f"/organizations/{eng.provider.id}/risk-methodologies", json={"name": "Mine"}
    )
    assert r.status_code == 403
    r = eng.client_admin.post(
        f"/organizations/{eng.client.id}/risk-methodologies", json={"name": "Mine"}
    )
    assert r.status_code == 403
    assert eng.client_admin.get(f"/risk-methodologies/{m['id']}").status_code == 404


# --------------------------------------------------------------------------- full cycle


def test_full_cycle_with_four_eyes_acceptance_and_nothing_automatic(
    reg: Reg,
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    e = reg.e
    asset = make_asset(e.lead, e.client, audit_id=reg.aid, name="File server")
    # A risk the client does not see until it is assessed and the register shared.
    r = reg.create(
        description="Encryption of shared files.",
        threat="Ransomware gang",
        categories=["operational", "financial"],
        asset_ids=[asset["id"]],
        control_refs=[{"framework": "iso_27001", "control_id": "A.8.13"}],
    )
    rid = r["id"]
    assert r["label"] == "RSK-001" and r["status"] == "IDENTIFIED" and r["inherent"] is None
    assert e.client_admin.get(f"{reg.base}/risk-register").status_code == 404
    bad_cat = e.lead.post(f"{reg.base}/risks", json={"title": "X risk", "categories": ["nope"]})
    assert bad_cat.status_code == 422 and code(bad_cat) == "risk.invalid_category"
    bad_ctl = e.lead.post(
        f"{reg.base}/risks",
        json={"title": "X risk", "control_refs": [{"framework": "iso_27001", "control_id": "Z"}]},
    )
    assert bad_ctl.status_code == 422 and code(bad_ctl) == "risk.invalid_control"
    # Rating: the level is read from the frozen matrix; residual not before a plan.
    assert code(reg.rate(rid, "residual", 1, 1)) == "risk.residual_too_early"
    assert reg.rate(rid, "inherent", 6, 1).status_code == 422
    r = reg.rate(rid, "inherent", 4, 4).json()
    assert r["inherent"] == {"likelihood": 4, "impact": 4, "level": "high"}
    assert r["status"] == "ASSESSED"
    # Planning needs a treatment, an owner, a due date and (to mitigate) a plan.
    resp = reg.move(rid, "TREATMENT_PLANNED")
    assert resp.status_code == 422 and code(resp) == "risk.plan_incomplete"
    assert code(reg.patch(rid, owner_user_id=str(e.lead.user.id))) == "risk.invalid_owner"
    resp = reg.patch(
        rid,
        treatment="mitigate",
        treatment_plan="Offline backups and EDR.",
        owner_user_id=str(e.client_admin.user.id),
        due_date=str(today() + timedelta(days=30)),
    )
    assert resp.status_code == 200, resp.text
    assert reg.move(rid, "TREATMENT_PLANNED").status_code == 200
    assert code(reg.move(rid, "ACCEPTED")) == "risk.invalid_transition"
    # Shared: the client now sees the risk, without internal details.
    share(reg)
    view = reg.risk(rid, e.client_admin)
    assert view["status"] == "TREATMENT_PLANNED" and view["ratings"] == []
    # Client updates: a comment from anyone, proposals only from the owner, reviewed first.
    url = f"{reg.base}/risks/{rid}/updates"
    assert e.client_user.post(url, json={"kind": "comment", "body": "Noted."}).status_code == 200
    r = e.client_user.post(
        url, json={"kind": "treatment_proposal", "body": "x x", "proposed_treatment": "transfer"}
    )
    assert r.status_code == 403 and code(r) == "risk.not_owner"
    r = e.client_admin.post(
        url,
        json={
            "kind": "treatment_proposal",
            "body": "<b>Cyber insurance</b> policy",
            "proposed_treatment": "transfer",
            "proposed_due_date": str(today() + timedelta(days=60)),
        },
    )
    assert r.status_code == 200, r.text
    proposal = next(u for u in r.json()["updates"] if u["kind"] == "treatment_proposal")
    assert proposal["status"] == "OPEN" and proposal["body"] == "<b>Cyber insurance</b> policy"
    assert reg.risk(rid)["treatment"] == "mitigate"  # nothing changes before the review
    v = reg.risk(rid)["version"]
    r = e.lead.post(
        f"{url}/{proposal['id']}/review", json={"version": v, "decision": "apply", "note": None}
    )
    assert r.status_code == 200, r.text
    assert r.json()["treatment"] == "transfer"
    assert r.json()["treatment_plan"] == "<b>Cyber insurance</b> policy"
    assert reg.move(rid, "IN_TREATMENT").status_code == 200
    assert code(reg.move(rid, "MONITORED")) == "risk.residual_required"
    assert reg.rate(rid, "residual", 3, 4).json()["residual"]["level"] == "high"
    # Acceptance above the threshold (medium): only the owner asks, the reviewer decides.
    acc_url = f"{reg.base}/risks/{rid}/acceptance"
    v = reg.risk(rid)["version"]
    body = {"version": v, "justification": "Budget approved for next year."}
    assert e.lead.post(acc_url, json=body).status_code == 403  # provider side cannot
    assert e.client_user.post(acc_url, json=body).status_code == 403  # not the owner
    r = e.client_admin.post(acc_url, json=body)
    assert r.status_code == 200, r.text
    pending = r.json()["pending_acceptance"]
    assert pending["requires_approval"] and pending["level"] == "high"
    assert r.json()["status"] == "IN_TREATMENT"
    assert code(e.client_admin.post(acc_url, json={**body, "version": r.json()["version"]})) == (
        "risk.acceptance_pending"
    )
    decide = f"{acc_url}/decision"
    # The lead (who chose the rating, and is never an independent reviewer) cannot decide.
    assert e.lead.post(decide, json={"decision": "approve"}).status_code == 403
    assert e.client_admin.post(decide, json={"decision": "approve"}).status_code == 403
    r = reg.reviewer.post(decide, json={"decision": "reject"})
    assert r.status_code == 422 and code(r) == "risk.note_required"
    r = reg.reviewer.post(decide, json={"decision": "approve", "note": "Accepted with review."})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "ACCEPTED" and r.json()["pending_acceptance"] is None
    assert r.json()["acceptances"][0]["status"] == "APPROVED"
    # Re-opened, then closed with a reason.
    assert reg.move(rid, "IN_TREATMENT").status_code == 200
    assert code(reg.move(rid, "CLOSED")) == "risk.reason_required"
    assert reg.move(rid, "CLOSED", "Server decommissioned.").status_code == 200
    assert code(reg.patch(rid, title="Changed title")) == "risk.closed"
    # Every rating is kept; the history has every step.
    ratings = db.scalars(select(RiskRating).where(RiskRating.risk_id == rid)).all()
    assert [(x.kind, x.level.value) for x in ratings] == [
        ("inherent", "high"),
        ("residual", "high"),
    ]
    actions = [h["action"] for h in e.lead.get(f"{reg.base}/risks/{rid}/history").json()]
    for a in (
        "create",
        "rate_inherent",
        "update",
        "status",
        "client_comment",
        "client_treatment_proposal",
        "client_update_review",
        "rate_residual",
        "acceptance_request",
        "acceptance_decision",
    ):
        assert a in actions, a
    assert e.client_admin.get(f"{reg.base}/risks/{rid}/history").status_code == 404
    # The reviewer was notified, the owner told of the decision.
    kinds = set(db.scalars(select(Notification.kind)).all())
    assert {"risk_register_shared", "risk_acceptance_requested", "risk_acceptance_decided"} <= {
        k.value for k in kinds
    }
    # The ratings table is append-only.
    with pytest.raises(DBAPIError):
        db.execute(text("UPDATE risk_ratings SET level = 'low'"))
    db.rollback()


def test_acceptance_within_threshold_needs_no_reviewer_and_changes_withdraw_it(
    reg: Reg,
) -> None:
    e = reg.e
    rid = reg.create(owner_user_id=str(e.client_admin.user.id))["id"]
    reg.rate(rid, "inherent", 2, 2)  # low
    share(reg)
    acc_url = f"{reg.base}/risks/{rid}/acceptance"
    v = reg.risk(rid)["version"]
    r = e.client_admin.post(acc_url, json={"version": v, "justification": "Low and known."})
    assert r.status_code == 200 and r.json()["status"] == "ACCEPTED"
    assert r.json()["acceptances"][0]["requires_approval"] is False
    # A pending acceptance is withdrawn when the risk changes.
    rid2 = reg.create(owner_user_id=str(e.client_admin.user.id))["id"]
    reg.rate(rid2, "inherent", 5, 5)
    v = reg.risk(rid2)["version"]
    r = e.client_admin.post(
        f"{reg.base}/risks/{rid2}/acceptance", json={"version": v, "justification": "Too costly."}
    )
    assert r.json()["pending_acceptance"]["level"] == "critical"
    reg.rate(rid2, "inherent", 5, 4)
    detail = reg.risk(rid2)
    assert detail["pending_acceptance"] is None
    assert detail["acceptances"][0]["status"] == "WITHDRAWN"
    # A stale version is refused.
    r = e.client_admin.post(
        f"{reg.base}/risks/{rid2}/acceptance", json={"version": 1, "justification": "Again."}
    )
    assert r.status_code == 409


def test_sources_inform_but_never_change_a_risk(reg: Reg, db: Session) -> None:
    e = reg.e
    rid = reg.create()["id"]
    reg.rate(rid, "inherent", 2, 3)
    before = reg.risk(rid)
    url = f"/audits/{reg.aid}/compliance/assessments"
    r = e.lead.post(
        url,
        json={
            "framework": "iso_27001",
            "control_id": "A.8.13",
            "status": "NON_COMPLIANT",
            "justification": "No tested backups.",
            "recommendation": "Test a restore every quarter.",
        },
    )
    assert r.status_code == 201, r.text
    gap = r.json()["id"]
    sugg = e.lead.get(f"{reg.base}/risk-register/suggestions").json()
    assert any(s["kind"] == "compliance" and s["source_id"] == gap for s in sugg)
    src_url = f"{reg.base}/risks/{rid}/sources"
    r = e.lead.post(src_url, json={"kind": "compliance", "source_id": gap})
    assert r.status_code == 200, r.text
    after = r.json()
    assert after["sources"][0]["label"].startswith("iso_27001 A.8.13")
    for k in ("inherent", "residual", "status", "treatment", "version"):
        assert after[k] == before[k], k
    assert e.lead.post(src_url, json={"kind": "compliance", "source_id": gap}).status_code == 409
    assert not any(
        s["source_id"] == gap for s in e.lead.get(f"{reg.base}/risk-register/suggestions").json()
    )
    # Ineligible / foreign sources are refused.
    compliant = e.lead.post(
        url,
        json={
            "framework": "iso_27001",
            "control_id": "A.5.15",
            "status": "COMPLIANT",
            "justification": "Policy reviewed.",
            "observations": [
                {
                    "method": "interview",
                    "observed_on": "2026-01-15",
                    "who": "Head of IT",
                    "text": "The access policy was shown and explained.",
                }
            ],
        },
    ).json()["id"]
    r = e.lead.post(src_url, json={"kind": "compliance", "source_id": compliant})
    assert r.status_code == 422 and code(r) == "risk.invalid_source"
    r = e.lead.post(src_url, json={"kind": "vulnerability", "source_id": gap})
    assert r.status_code == 422
    # The client never sees a compliance source.
    share(reg)
    assert reg.risk(rid, e.client_admin)["sources"] == []
    sid = after["sources"][0]["id"]
    r = e.lead.post(f"{src_url}/{sid}/remove")
    assert r.status_code == 200 and r.json()["sources"] == []
    assert r.json()["version"] == before["version"]
    # No compliance assessment was created or changed by the register.
    assert db.scalar(select(func.count()).select_from(ComplianceAssessment)) == 2


def test_isolation_permissions_and_team_gating(
    reg: Reg,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    e = reg.e
    rid = reg.create()["id"]
    other_provider = make_org(OrganizationKind.PROVIDER, name="Other Firm")
    other_client = make_org(OrganizationKind.CLIENT, name="Other Client")
    for s in (
        privileged(other_provider, Role.LEAD_AUDITOR),
        privileged(other_client, Role.CLIENT_ADMIN),
    ):
        assert s.get(f"{reg.base}/risk-register").status_code == 404
        assert s.get(f"{reg.base}/risks/{rid}").status_code == 404
        assert s.post(f"{reg.base}/risks", json={"title": "Injected"}).status_code == 404
    # An organisation auditor without a team role cannot manage risks.
    assert e.auditor.post(f"{reg.base}/risks", json={"title": "Not mine"}).status_code in (403, 404)
    # The client cannot write the register, and does not see an unshared one.
    assert e.client_admin.post(f"{reg.base}/risks", json={"title": "Client"}).status_code == 403
    assert e.client_admin.get(f"{reg.base}/risk-register").status_code == 404
    share(reg)
    # Shared, but IDENTIFIED risks stay internal.
    data = e.client_admin.get(f"{reg.base}/risk-register").json()
    assert data["risks"] == []
    assert e.client_admin.get(f"{reg.base}/risks/{rid}").status_code == 404
    assert e.client_admin.get(f"{reg.base}/risk-register/history").status_code == 404
    assert e.client_admin.get(f"{reg.base}/risk-register/suggestions").status_code == 403
    # One register per audit; only published versions of the audit's own provider.
    r = e.lead.post(f"{reg.base}/risk-register", json={"methodology_version_id": reg.version["id"]})
    assert r.status_code == 409 and code(r) == "risk.register_exists"
    foreign_lead = privileged(other_provider, Role.LEAD_AUDITOR)
    foreign = publish(foreign_lead, new_methodology(foreign_lead, other_provider.id))
    aid2 = str(create_audit(e, title="Second audit")["id"])
    r = e.lead.post(f"/audits/{aid2}/risk-register", json={"methodology_version_id": foreign["id"]})
    assert r.status_code == 422 and code(r) == "risk.invalid_methodology_version"
    # Permission hints follow the server-side rules.
    perms = e.lead.get(f"/audits/{reg.aid}").json()["permissions"]
    assert perms["manage_risks"] and not perms["approve_risks"] and not perms["respond_risks"]
    perms = reg.reviewer.get(f"/audits/{reg.aid}").json()["permissions"]
    assert perms["approve_risks"] and not perms["manage_risks"]
    perms = e.client_user.get(f"/audits/{reg.aid}").json()["permissions"]
    assert perms["respond_risks"] and not perms["manage_risks"]


def test_idempotent_creation_and_stale_versions(reg: Reg) -> None:
    e = reg.e
    headers = {**e.lead.headers(), "Idempotency-Key": "risk-create-0001"}
    url = f"{API}{reg.base}/risks"
    a = e.lead.client.post(url, json={"title": "Phishing"}, headers=headers)
    b = e.lead.client.post(url, json={"title": "Phishing"}, headers=headers)
    assert a.status_code == b.status_code == 201 and a.json()["id"] == b.json()["id"]
    rid = a.json()["id"]
    r = e.lead.patch(f"{reg.base}/risks/{rid}", json={"version": 99, "title": "Other"})
    assert r.status_code == 409 and code(r) == "operations.stale_version"


def test_report_sections_escape_text_and_show_the_frozen_matrix(reg: Reg, db: Session) -> None:
    rid = reg.create(title="<script>alert(1)</script> risk", description="<img src=x>")["id"]
    reg.rate(rid, "inherent", 5, 5)
    hidden = reg.create(title="Not assessed")["id"]
    assert hidden
    audit = db.get(Audit, reg.aid)
    section = reg_svc.snapshot_section(db, audit)
    assert section is not None
    assert [r["title"] for r in section["risks"]] == ["<script>alert(1)</script> risk"]
    assert section["methodology"]["sha256"] == reg.version["definition_sha256"]
    assert section["counts"]["critical"] == 1 and section["maps"]["inherent"][4][4]["count"] == 1
    snapshot = {
        "audit": {"reference": "AUD-1", "title": "T"},
        "risk_register": section,
    }
    for key in ("risk_register", 1), ("compliance", 3):
        tpl = rtpl.TEMPLATES[key]
        ctx = rtpl.Context(snapshot, {"report_id": "x" * 8, "number": 1}, {}, {}, "ro", False)
        blocks = []
        for name, fn in tpl.sections:
            if name.startswith("risk"):
                blocks += fn(ctx)
        doc = rtpl.Document("t", "s", False, "ro", "h", blocks)
        html = render_html(doc).decode()
        assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
        assert "critic" in html
    # Earlier templates are unchanged. Sprint 10 added compliance v4 and risk register v2:
    # each is the Sprint 09 template plus the client library documents section. Sprint 17
    # made compliance v5 current: v4 plus two sections.
    assert ("compliance", 2) in rtpl.TEMPLATES and ("compliance", 1) in rtpl.TEMPLATES
    assert rtpl.CURRENT_TEMPLATE[rtpl.ReportKind.COMPLIANCE] == ("compliance", 5)
    v5 = rtpl.TEMPLATES[("compliance", 5)].section_keys()
    assert [k for k in v5 if k not in ("control_sources", "earlier_noncompliances")] == (
        rtpl.TEMPLATES[("compliance", 4)].section_keys()
    )
    assert rtpl.CURRENT_TEMPLATE[rtpl.ReportKind.RISK_REGISTER] == ("risk_register", 3)
    for new, old in (
        (("compliance", 4), ("compliance", 3)),
        (("risk_register", 2), ("risk_register", 1)),
    ):
        keys = rtpl.TEMPLATES[new].section_keys()
        assert [k for k in keys if k != "library_documents"] == rtpl.TEMPLATES[old].section_keys()
    # Without a register the sections say so.
    ctx = rtpl.Context(
        {"audit": snapshot["audit"]}, {"report_id": "x" * 8, "number": 1}, {}, {}, "en", False
    )
    assert "no risk register" in str(rtpl.sec_risk_heatmap(ctx))


def test_reminders_and_dashboards(reg: Reg, db: Session) -> None:
    e = reg.e
    rid = reg.create(
        owner_user_id=str(e.client_admin.user.id),
        treatment="avoid",
        treatment_plan="Retire the service.",
        due_date=str(today() + timedelta(days=1)),
    )["id"]
    reg.rate(rid, "inherent", 5, 4)
    assert reg.move(rid, "TREATMENT_PLANNED").status_code == 200
    share(reg)
    first = maintenance.run(db)
    assert first["risk_treatments_due"] == 1
    assert maintenance.run(db)["risk_treatments_due"] == 0  # once per due date
    db.commit()

    def counters(s: LoggedIn, kind: str) -> dict[str, int]:
        return {c["key"]: c["value"] for c in s.get(f"/dashboards/{kind}").json()["counters"]}

    lead = counters(e.lead, "lead")
    assert lead["risks_open"] == 1 and lead["risks_high"] == 1
    client = counters(e.client_admin, "client")
    assert client["risks_owned"] == 1
    v = reg.risk(rid)["version"]
    e.client_admin.post(
        f"{reg.base}/risks/{rid}/acceptance", json={"version": v, "justification": "Too costly."}
    )
    reviewer = counters(reg.reviewer, "reviewer")
    assert reviewer["risk_acceptances_pending"] == 1
    # No risk was created by any of this.
    assert db.scalar(select(func.count()).select_from(AuditRisk)) == 1


def test_confirmed_vulnerability_is_a_source_and_suggestion_only(
    eng: Engagement,  # noqa: F811
    db: Session,
) -> None:
    from tests.test_vuln_workflow import add_software, ingest

    ingest(db)
    e = eng
    version = publish(e.lead, new_methodology(e.lead, e.provider.id))
    aid = str(create_audit(e)["id"])
    assert (
        e.lead.post(
            f"/audits/{aid}/risk-register", json={"methodology_version_id": version["id"]}
        ).status_code
        == 201
    )
    asset = make_asset(e.lead, e.client, audit_id=aid)
    add_software(e.lead, e.client.id, asset["id"])
    assert e.lead.post(f"/audits/{aid}/vulnerabilities/correlate").status_code == 200
    match = e.lead.get(f"/audits/{aid}/vulnerabilities").json()["items"][0]
    r = e.lead.post(f"/audits/{aid}/risks", json={"title": "Web server compromise"})
    rid = r.json()["id"]
    url = f"/audits/{aid}/risks/{rid}/sources"
    # Not confirmed yet: refused as a source.
    r = e.lead.post(url, json={"kind": "vulnerability", "source_id": match["id"]})
    assert r.status_code == 422 and code(r) == "risk.invalid_source"
    r = e.lead.post(
        f"/audits/{aid}/vulnerabilities/{match['id']}/decision",
        json={"status": "CONFIRMED", "note": "Version verified on the host."},
    )
    assert r.status_code == 200, r.text
    before = e.lead.get(f"/audits/{aid}/risks/{rid}").json()
    r = e.lead.post(url, json={"kind": "vulnerability", "source_id": match["id"]})
    assert r.status_code == 200, r.text
    after = r.json()
    assert after["sources"][0]["kind"] == "vulnerability"
    assert "CVE-" in after["sources"][0]["label"]
    # Linking the vulnerability rated nothing and moved nothing.
    for k in ("inherent", "residual", "status", "treatment", "version"):
        assert after[k] == before[k], k
    assert db.scalar(select(func.count()).select_from(RiskRating)) == 0
    # The register never creates a risk from a vulnerability by itself.
    assert db.scalar(select(func.count()).select_from(AuditRisk)) == 1
