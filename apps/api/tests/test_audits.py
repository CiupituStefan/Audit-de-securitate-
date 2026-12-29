"""Sprint 02 — audit management, scope, authorization, active-testing gate."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any

import pyotp
import pytest
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.audit_domain import AuditStatus
from app.core.errors import AppError
from app.core.rbac import OrganizationKind, Role
from app.models import (
    Asset,
    Audit,
    AuditAuthorization,
    AuditEvent,
    Membership,
    Organization,
    ProviderClientLink,
)
from app.services import testing_gate
from tests.conftest import LoggedIn

PDF = b"%PDF-1.4\n1 0 obj<< /Type /Catalog >>endobj\ntrailer<<>>\n%%EOF\n"
today = date.today  # at the time of use: a run may cross midnight


@dataclass
class Engagement:
    provider: Organization
    client: Organization
    lead: LoggedIn
    auditor: LoggedIn
    client_admin: LoggedIn
    client_user: LoggedIn


@pytest.fixture
def privileged(make_user, session_for):  # type: ignore[no-untyped-def]
    def _make(org: Organization | None, role: Role | None, **kw: Any) -> LoggedIn:
        secret = pyotp.random_base32()
        user = make_user(org, role, mfa_secret=secret, **kw)
        return session_for(user, secret)

    return _make


def link(db: Session, provider: Organization, client: Organization) -> None:
    db.add(
        ProviderClientLink(provider_organization_id=provider.id, client_organization_id=client.id)
    )
    db.flush()


@pytest.fixture
def eng(make_org, make_user, session_for, privileged, db: Session) -> Engagement:
    provider = make_org(OrganizationKind.PROVIDER, name="Audit Firm")
    client = make_org(OrganizationKind.CLIENT, name="Acme Client")
    link(db, provider, client)
    return Engagement(
        provider=provider,
        client=client,
        lead=privileged(provider, Role.LEAD_AUDITOR),
        auditor=privileged(provider, Role.AUDITOR),
        client_admin=privileged(client, Role.CLIENT_ADMIN),
        client_user=session_for(make_user(client, Role.CLIENT_USER)),
    )


def create_audit(e: Engagement, **over: Any) -> dict[str, Any]:
    body = {
        "provider_organization_id": str(e.provider.id),
        "client_organization_id": str(e.client.id),
        "title": "ISO 27001 readiness audit",
        "description": "Annual audit",
        "lead_auditor_id": str(e.lead.user.id),
        "start_date": str(today()),
        "end_date": str(today() + timedelta(days=30)),
        **over,
    }
    r = e.lead.post("/audits", json=body)
    assert r.status_code == 201, r.text
    return r.json()


SCOPE = {
    "objectives": "Assess the perimeter and the customer portal.",
    "systems": ["Customer portal"],
    "networks": ["10.0.0.0/24"],
    "domains": ["portal.acme.example", "*.api.acme.example"],
    "exclusions": ["10.0.0.99/32", "legacy.api.acme.example"],
    "frameworks": ["iso_27001", "nis2"],
    "methodology": "OWASP WSTG, NIST SP 800-115",
}


def approve_scope(e: Engagement, audit_id: str, **fields: Any) -> dict[str, Any]:
    r = e.lead.post(f"/audits/{audit_id}/scope/versions", json={**SCOPE, **fields})
    assert r.status_code == 201, r.text
    vid = r.json()["id"]
    assert e.lead.post(f"/audits/{audit_id}/scope/versions/{vid}/submit").status_code == 200
    r = e.client_admin.post(f"/audits/{audit_id}/scope/versions/{vid}/approve", json={})
    assert r.status_code == 200, r.text
    return r.json()


def make_asset(s: LoggedIn, org: Organization, **over: Any) -> dict[str, Any]:
    body = {
        "name": "Portal web server",
        "asset_type": "web_application",
        "hostname": "portal.acme.example",
        "ip_address": "10.0.0.10",
        "environment": "production",
        "criticality": "high",
        **over,
    }
    r = s.post(f"/organizations/{org.id}/assets", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def approved_authorization(
    e: Engagement,
    audit_id: str,
    asset_ids: list[str],
    valid_from: date = today(),
    valid_until: date = today() + timedelta(days=30),
) -> dict[str, Any]:
    r = e.lead.post(
        f"/audits/{audit_id}/authorizations",
        json={
            "client_signatory_name": "Maria Ionescu",
            "client_signatory_title": "CISO",
            "client_signatory_email": "ciso@acme.example.com",
            "provider_responsible_user_id": str(e.lead.user.id),
            "issued_on": str(valid_from),
            "valid_from": str(valid_from),
            "valid_until": str(valid_until),
            "operational_restrictions": "No testing between 08:00 and 18:00.",
            "asset_ids": asset_ids,
        },
    )
    assert r.status_code == 201, r.text
    aid = r.json()["id"]
    r = e.lead.post(
        f"/audits/{audit_id}/authorizations/{aid}/documents",
        files={"file": ("authorization.pdf", PDF, "application/pdf")},
    )
    assert r.status_code == 201, r.text
    r = e.client_admin.post(f"/audits/{audit_id}/authorizations/{aid}/approve")
    assert r.status_code == 200, r.text
    return r.json()


def transition(s: LoggedIn, audit_id: str, to: str, reason: str | None = None):  # type: ignore[no-untyped-def]
    return s.post(f"/audits/{audit_id}/transitions", json={"to_status": to, "reason": reason})


# ---------------------------------------------------------------------------
# Audit management
# ---------------------------------------------------------------------------


def test_create_and_edit_audit(eng: Engagement) -> None:
    audit = create_audit(eng)
    assert audit["status"] == "DRAFT"
    assert audit["reference"] == f"AUD-{today().year}-0001"
    assert audit["client_organization"]["name"] == "Acme Client"
    assert audit["lead_auditor"]["id"] == str(eng.lead.user.id)
    assert audit["viewer_side"] == "provider"
    assert audit["permissions"]["manage"] is True
    assert audit["allowed_transitions"] == ["CANCELLED"]  # PENDING_APPROVAL needs a scope

    second = create_audit(eng, title="Second audit")
    assert second["reference"] == f"AUD-{today().year}-0002"

    r = eng.lead.patch(
        f"/audits/{audit['id']}",
        json={
            "title": "ISO 27001 certification audit",
            "lead_auditor_id": str(eng.auditor.user.id),
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["title"] == "ISO 27001 certification audit"
    assert r.json()["lead_auditor"]["id"] == str(eng.auditor.user.id)

    # Server-side validation.
    bad = eng.lead.patch(f"/audits/{audit['id']}", json={"end_date": "2000-01-01"})
    assert bad.status_code == 422
    assert bad.json()["error"]["code"] == "validation.end_before_start"
    not_auditor = eng.lead.patch(
        f"/audits/{audit['id']}", json={"lead_auditor_id": str(eng.client_admin.user.id)}
    )
    assert not_auditor.status_code == 422
    assert eng.lead.patch(f"/audits/{audit['id']}", json={"title": "x"}).status_code == 422
    assert eng.lead.patch(f"/audits/{audit['id']}", json={"status": "COMPLETED"}).status_code == 422

    history = eng.lead.get(f"/audits/{audit['id']}/history").json()
    actions = [h["action"] for h in history]
    assert actions[-1] == "audit.create"
    update_event = next(h for h in history if h["action"] == "audit.update")
    assert update_event["details"]["changes"]["title"]["to"] == "ISO 27001 certification audit"
    assert "ip_address" not in update_event

    # Client side can read but not edit.
    assert eng.client_user.get(f"/audits/{audit['id']}").json()["viewer_side"] == "client"
    assert (
        eng.client_admin.patch(f"/audits/{audit['id']}", json={"title": "Hack"}).status_code == 403
    )
    assert eng.auditor.patch(f"/audits/{audit['id']}", json={"title": "Nope"}).status_code == 403


def test_audit_list_search_filter_and_pagination(eng: Engagement, make_user, login) -> None:
    create_audit(eng, title="Network penetration test")
    create_audit(eng, title="GDPR compliance review")
    third = create_audit(eng, title="Cloud configuration review")
    transition(eng.lead, third["id"], "CANCELLED", "Client postponed")

    page = eng.lead.get("/audits", params={"page_size": 2}).json()
    assert page["total"] == 3 and len(page["items"]) == 2 and page["page"] == 1
    page2 = eng.lead.get("/audits", params={"page_size": 2, "page": 2}).json()
    assert len(page2["items"]) == 1
    ids = {a["id"] for a in page["items"] + page2["items"]}
    assert len(ids) == 3

    assert eng.lead.get("/audits", params={"q": "gdpr"}).json()["total"] == 1
    assert eng.lead.get("/audits", params={"q": "acme"}).json()["total"] == 3  # client name
    assert eng.lead.get("/audits", params={"q": "AUD-"}).json()["total"] == 3  # reference
    assert eng.lead.get("/audits", params={"q": "%"}).json()["total"] == 0  # LIKE escaped
    assert eng.lead.get("/audits", params={"status": "CANCELLED"}).json()["total"] == 1
    assert eng.lead.get("/audits", params={"status": "BOGUS"}).status_code == 422
    assert eng.client_user.get("/audits").json()["total"] == 3

    outsider = make_user()
    assert login(outsider).get("/audits").json()["total"] == 0


def test_audit_creation_requires_permission_and_link(eng: Engagement, make_org, privileged) -> None:
    body = {
        "provider_organization_id": str(eng.provider.id),
        "client_organization_id": str(eng.client.id),
        "title": "Audit",
        "lead_auditor_id": str(eng.lead.user.id),
    }
    assert eng.auditor.post("/audits", json=body).status_code == 403  # auditor: no audit:manage
    # Client roles cannot create audits on behalf of a provider they do not belong to.
    assert eng.client_admin.post("/audits", json=body).status_code == 404
    unlinked = make_org(OrganizationKind.CLIENT)
    r = eng.lead.post("/audits", json={**body, "client_organization_id": str(unlinked.id)})
    assert r.status_code == 404
    # A provider org_admin of another firm cannot use this provider either.
    other_admin = privileged(make_org(OrganizationKind.PROVIDER), Role.ORG_ADMIN)
    assert other_admin.post("/audits", json=body).status_code == 404


def test_status_transitions_are_validated(eng: Engagement, db: Session) -> None:
    audit = create_audit(eng)
    aid = audit["id"]
    r = transition(eng.lead, aid, "IN_PROGRESS")
    assert r.status_code == 409 and r.json()["error"]["code"] == "audit.invalid_transition"
    r = transition(eng.lead, aid, "PENDING_APPROVAL")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "audit.precondition.scope_missing"

    # Draft scope is enough to request approval.
    v = eng.lead.post(f"/audits/{aid}/scope/versions", json=SCOPE).json()
    assert transition(eng.lead, aid, "PENDING_APPROVAL").json()["status"] == "PENDING_APPROVAL"
    r = transition(eng.lead, aid, "APPROVED")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "audit.precondition.scope_not_approved"

    eng.lead.post(f"/audits/{aid}/scope/versions/{v['id']}/submit")
    eng.client_admin.post(f"/audits/{aid}/scope/versions/{v['id']}/approve", json={})
    r = transition(eng.lead, aid, "APPROVED")
    assert r.json()["error"]["code"] == "audit.precondition.authorization_invalid"

    asset = make_asset(eng.client_admin, eng.client)
    approved_authorization(eng, aid, [asset["id"]])
    detail = eng.lead.get(f"/audits/{aid}").json()
    assert "APPROVED" in detail["allowed_transitions"]
    for target in ("APPROVED", "IN_PROGRESS", "EVIDENCE_COLLECTION", "REVIEW"):
        r = transition(eng.lead, aid, target)
        assert r.status_code == 200, r.text
        assert r.json()["status"] == target
    # Step back is allowed, skipping ahead is not.
    assert transition(eng.lead, aid, "EVIDENCE_COLLECTION").status_code == 200
    assert transition(eng.lead, aid, "COMPLETED").status_code == 409
    transition(eng.lead, aid, "REVIEW")
    # Sprint 03 (four-eyes on completion): the lead auditor cannot complete their own
    # audit; an independent reviewer of the team does.
    r = transition(eng.lead, aid, "COMPLETED")
    assert r.status_code == 403
    r = eng.lead.post(
        f"/audits/{aid}/team", json={"user_id": str(eng.auditor.user.id), "role": "reviewer"}
    )
    assert r.status_code == 201, r.text
    done = transition(eng.auditor, aid, "COMPLETED").json()
    assert done["status"] == "COMPLETED" and done["allowed_transitions"] == []
    # Terminal: no more changes.
    assert transition(eng.lead, aid, "CANCELLED", "late").status_code == 409
    assert eng.lead.patch(f"/audits/{aid}", json={"title": "Edited"}).status_code == 409

    # Client cannot drive the workflow; the denial is audited.
    other = create_audit(eng, title="Other")
    assert transition(eng.client_admin, other["id"], "CANCELLED", "no").status_code == 403
    denied = db.scalars(select(AuditEvent).where(AuditEvent.action == "authz.denied")).all()
    assert any(e.actor_user_id == eng.client_admin.user.id for e in denied)

    # Cancellation requires a reason.
    r = transition(eng.lead, other["id"], "CANCELLED")
    assert r.status_code == 422 and r.json()["error"]["code"] == "audit.cancel_reason_required"
    r = transition(eng.lead, other["id"], "CANCELLED", "Engagement terminated by client")
    assert r.json()["status"] == "CANCELLED"
    assert r.json()["cancellation_reason"] == "Engagement terminated by client"

    history = eng.lead.get(f"/audits/{aid}/history").json()
    changes = [
        (h["details"]["from"], h["details"]["to"])
        for h in history
        if h["action"] == "audit.status_change" and h["outcome"] == "success"
    ]
    assert ("REVIEW", "COMPLETED") in changes and ("DRAFT", "PENDING_APPROVAL") in changes


# ---------------------------------------------------------------------------
# Scope
# ---------------------------------------------------------------------------


def test_scope_validation_versioning_and_client_approval(eng: Engagement) -> None:
    aid = create_audit(eng)["id"]
    base = f"/audits/{aid}/scope/versions"
    for bad in (
        {"networks": ["999.1.1.1/24"]},
        {"networks": ["0.0.0.0/0"]},
        {"domains": ["not a domain"]},
        {"frameworks": ["made_up"]},
        {"systems": ["x" * 300]},
    ):
        r = eng.lead.post(base, json=bad)
        assert r.status_code == 422, bad
    assert eng.client_admin.post(base, json=SCOPE).status_code == 403  # client cannot draft

    v1 = eng.lead.post(
        base, json={"networks": ["10.0.0.5/24"], "domains": ["Portal.Acme.Example."]}
    )
    assert v1.status_code == 201
    v1j = v1.json()
    assert v1j["version"] == 1 and v1j["status"] == "DRAFT"
    assert v1j["networks"] == ["10.0.0.0/24"] and v1j["domains"] == ["portal.acme.example"]
    assert eng.lead.post(base, json={}).status_code == 409  # one open version at a time

    r = eng.lead.post(f"{base}/{v1j['id']}/submit")
    assert r.status_code == 422 and r.json()["error"]["code"] == "scope.objectives_required"
    r = eng.lead.patch(f"{base}/{v1j['id']}", json={"objectives": "Perimeter review"})
    assert r.json()["objectives"] == "Perimeter review"
    assert eng.lead.post(f"{base}/{v1j['id']}/submit").json()["status"] == "SUBMITTED"
    assert eng.lead.patch(f"{base}/{v1j['id']}", json={"objectives": "x"}).status_code == 409

    # Only the client side may decide.
    assert eng.lead.post(f"{base}/{v1j['id']}/approve", json={}).status_code == 403
    assert eng.client_user.post(f"{base}/{v1j['id']}/approve", json={}).status_code == 403
    r = eng.client_admin.post(f"{base}/{v1j['id']}/reject", json={})
    assert r.status_code == 422
    r = eng.client_admin.post(f"{base}/{v1j['id']}/reject", json={"note": "Add the API domains"})
    assert r.json()["status"] == "REJECTED"
    assert r.json()["decided_by"]["id"] == str(eng.client_admin.user.id)

    # A new version starts from the latest content.
    v2 = eng.lead.post(base, json={"domains": ["portal.acme.example", "*.api.acme.example"]}).json()
    assert v2["version"] == 2 and v2["objectives"] == "Perimeter review"
    assert v2["networks"] == ["10.0.0.0/24"]
    eng.lead.post(f"{base}/{v2['id']}/submit")
    assert eng.client_admin.post(f"{base}/{v2['id']}/approve", json={}).json()["status"] == (
        "APPROVED"
    )
    assert eng.lead.patch(f"{base}/{v2['id']}", json={"objectives": "x"}).status_code == 409

    # Changing an approved scope = new version + new approval; old one is superseded.
    v3 = eng.lead.post(
        base, json={"change_summary": "Added DMZ", "networks": ["10.0.0.0/24", "192.168.10.0/24"]}
    )
    v3j = v3.json()
    eng.lead.post(f"{base}/{v3j['id']}/submit")
    detail = eng.lead.get(f"/audits/{aid}").json()
    assert detail["scope"] == {"approved_version": 2, "open_version": 3, "open_status": "SUBMITTED"}
    eng.client_admin.post(f"{base}/{v3j['id']}/approve", json={})
    versions = eng.client_user.get(base).json()
    assert [(v["version"], v["status"]) for v in versions] == [
        (3, "APPROVED"),
        (2, "SUPERSEDED"),
        (1, "REJECTED"),
    ]
    actions = {h["action"] for h in eng.lead.get(f"/audits/{aid}/history").json()}
    assert {
        "scope.version_create",
        "scope.update",
        "scope.submit",
        "scope.approve",
        "scope.reject",
    } <= actions


def test_nobody_approves_their_own_scope(eng: Engagement, privileged, db: Session) -> None:
    # A person holding roles on both sides still cannot approve their own submission.
    dual = privileged(eng.provider, Role.LEAD_AUDITOR)
    db.add(Membership(user_id=dual.user.id, organization_id=eng.client.id, role=Role.CLIENT_ADMIN))
    db.flush()
    db.expire_all()
    aid = create_audit(eng)["id"]
    v = dual.post(f"/audits/{aid}/scope/versions", json=SCOPE).json()
    dual.post(f"/audits/{aid}/scope/versions/{v['id']}/submit")
    r = dual.post(f"/audits/{aid}/scope/versions/{v['id']}/approve", json={})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "approval.self_approval"


# ---------------------------------------------------------------------------
# Authorization
# ---------------------------------------------------------------------------


def test_authorization_lifecycle(eng: Engagement, make_org, db: Session) -> None:
    aid = create_audit(eng)["id"]
    asset = make_asset(eng.client_admin, eng.client)
    payload = {
        "client_signatory_name": "Maria Ionescu",
        "provider_responsible_user_id": str(eng.lead.user.id),
        "issued_on": str(today()),
        "valid_from": str(today()),
        "valid_until": str(today() + timedelta(days=10)),
        "asset_ids": [asset["id"]],
    }
    base = f"/audits/{aid}/authorizations"
    r = eng.lead.post(base, json=payload)
    assert r.status_code == 409 and r.json()["error"]["code"] == "authorization.scope_not_approved"

    approve_scope(eng, aid)
    assert eng.client_admin.post(base, json=payload).status_code == 403  # provider records it
    bad_dates = {**payload, "valid_until": str(today() - timedelta(days=1))}
    assert eng.lead.post(base, json=bad_dates).status_code == 422

    foreign_org = make_org(OrganizationKind.CLIENT)
    foreign = Asset(
        organization_id=foreign_org.id,
        name="Foreign",
        asset_type="server",
        environment="production",
        criticality="low",
        source="client_declared",
    )
    db.add(foreign)
    db.flush()
    r = eng.lead.post(base, json={**payload, "asset_ids": [str(foreign.id)]})
    assert r.status_code == 422 and r.json()["error"]["code"] == "authorization.invalid_assets"

    created = eng.lead.post(base, json=payload).json()
    assert created["status"] == "DRAFT" and created["effective_status"] == "DRAFT"
    assert created["scope_version"] == 1 and created["assets"][0]["id"] == asset["id"]
    auth_id = created["id"]

    r = eng.client_admin.post(f"{base}/{auth_id}/approve")
    assert r.status_code == 409 and r.json()["error"]["code"] == "authorization.document_required"

    # Versioned documents.
    for name in ("draft-letter.pdf", "signed-letter.pdf"):
        r = eng.lead.post(
            f"{base}/{auth_id}/documents", files={"file": (name, PDF, "application/pdf")}
        )
        assert r.status_code == 201, r.text
    docs = r.json()["documents"]
    assert [(d["version"], d["filename"]) for d in docs] == [
        (2, "signed-letter.pdf"),
        (1, "draft-letter.pdf"),
    ]

    r = eng.lead.patch(f"{base}/{auth_id}", json={"operational_restrictions": "Night only"})
    assert r.json()["operational_restrictions"] == "Night only"

    assert eng.lead.post(f"{base}/{auth_id}/approve").status_code == 403  # provider cannot
    assert eng.client_user.post(f"{base}/{auth_id}/approve").status_code == 403
    approved = eng.client_admin.post(f"{base}/{auth_id}/approve").json()
    assert approved["status"] == "APPROVED" and approved["effective_status"] == "ACTIVE"
    assert approved["approved_by"]["id"] == str(eng.client_admin.user.id)
    # Approved authorizations are immutable.
    assert eng.lead.patch(f"{base}/{auth_id}", json={"notes": "x"}).status_code == 409
    r = eng.lead.post(
        f"{base}/{auth_id}/documents", files={"file": ("x.pdf", PDF, "application/pdf")}
    )
    assert r.status_code == 409

    # Revocation by the client.
    r = eng.client_admin.post(f"{base}/{auth_id}/revoke", json={"reason": "Contract ended"})
    assert r.json()["status"] == "REVOKED" and r.json()["effective_status"] == "REVOKED"
    assert eng.lead.get(f"/audits/{aid}/active-testing-eligibility").json()["checks"][2] == {
        "code": "authorization_valid",
        "passed": False,
    }
    actions = {h["action"] for h in eng.lead.get(f"/audits/{aid}/history").json()}
    assert {
        "authorization.create",
        "authorization.update",
        "authorization.document_upload",
        "authorization.approve",
        "authorization.revoke",
    } <= actions


def test_authorization_expiry(eng: Engagement, db: Session) -> None:
    aid = create_audit(eng)["id"]
    approve_scope(eng, aid)
    asset = make_asset(eng.client_admin, eng.client)
    auth = approved_authorization(eng, aid, [asset["id"]])
    assert eng.lead.get(f"/audits/{aid}").json()["authorization"]["active_until"] == str(
        today() + timedelta(days=30)
    )

    # Time passes: the validity period ends.
    db.execute(
        update(AuditAuthorization)
        .where(AuditAuthorization.id == auth["id"])
        .values(
            valid_from=today() - timedelta(days=20),
            issued_on=today() - timedelta(days=20),
            valid_until=today() - timedelta(days=1),
        )
    )
    db.flush()
    db.expire_all()
    listed = eng.lead.get(f"/audits/{aid}/authorizations").json()
    assert listed[0]["status"] == "APPROVED" and listed[0]["effective_status"] == "EXPIRED"
    gate = eng.lead.get(f"/audits/{aid}/active-testing-eligibility").json()
    assert gate["allowed"] is False and gate["authorization_id"] is None
    transition(eng.lead, aid, "PENDING_APPROVAL")
    r = transition(eng.lead, aid, "APPROVED")
    assert r.json()["error"]["code"] == "audit.precondition.authorization_invalid"

    # Future-dated authorizations are not valid yet.
    db.execute(
        update(AuditAuthorization)
        .where(AuditAuthorization.id == auth["id"])
        .values(
            valid_from=today() + timedelta(days=5),
            issued_on=today(),
            valid_until=today() + timedelta(days=9),
        )
    )
    db.flush()
    db.expire_all()
    listed = eng.lead.get(f"/audits/{aid}/authorizations").json()
    assert listed[0]["effective_status"] == "NOT_YET_VALID"

    # An already expired authorization cannot be approved.
    r = eng.lead.post(
        f"/audits/{aid}/authorizations",
        json={
            "client_signatory_name": "Maria Ionescu",
            "provider_responsible_user_id": str(eng.lead.user.id),
            "issued_on": str(today() - timedelta(days=30)),
            "valid_from": str(today() - timedelta(days=30)),
            "valid_until": str(today() - timedelta(days=2)),
            "asset_ids": [asset["id"]],
        },
    )
    expired_id = r.json()["id"]
    eng.lead.post(
        f"/audits/{aid}/authorizations/{expired_id}/documents",
        files={"file": ("a.pdf", PDF, "application/pdf")},
    )
    r = eng.client_admin.post(f"/audits/{aid}/authorizations/{expired_id}/approve")
    assert r.status_code == 409 and r.json()["error"]["code"] == "authorization.already_expired"


# ---------------------------------------------------------------------------
# Active testing gate
# ---------------------------------------------------------------------------


def prove_asset_control(
    eng: Engagement, privileged: Any, monkeypatch: Any, audit_id: str, domain: str, cidrs: list[str]
) -> None:
    """Sprint 03: the client proves control of a domain (DNS TXT) and IP ranges
    (documented attestation confirmed by a second client approver)."""
    from app.services import ownership

    base = f"/organizations/{eng.client.id}/ownership"
    challenge = eng.client_admin.post(f"{base}/domains", json={"domain": domain}).json()
    monkeypatch.setattr(
        ownership,
        "lookup_txt",
        lambda name: ownership.TxtAnswer(records=[challenge["record_value"]], resolver="test"),
    )
    r = eng.client_admin.post(f"{base}/domains/{challenge['id']}/check")
    assert r.status_code == 200 and r.json()["status"] == "verified", r.text
    doc_id = eng.lead.get(f"/audits/{audit_id}/authorizations").json()[0]["documents"][0]["id"]
    second_approver = privileged(eng.client, Role.CLIENT_ADMIN)
    for cidr in cidrs:
        att = eng.client_admin.post(
            f"{base}/ip-ranges",
            json={
                "cidr": cidr,
                "document_id": doc_id,
                "authorized_person_name": "Maria Ionescu",
                "authorized_person_title": "CISO",
                "statement": "Acme Client operates and controls this address range.",
            },
        ).json()
        r = second_approver.post(f"{base}/ip-ranges/{att['id']}/confirm", json={})
        assert r.status_code == 200 and r.json()["status"] == "confirmed", r.text


def test_active_testing_gate(eng: Engagement, db: Session, privileged, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    aid = create_audit(eng)["id"]
    approve_scope(eng, aid)
    in_scope = make_asset(eng.client_admin, eng.client)
    excluded = make_asset(
        eng.client_admin, eng.client, name="Excluded", hostname=None, ip_address="10.0.0.99"
    )
    outside = make_asset(
        eng.client_admin, eng.client, name="Outside", hostname=None, ip_address="172.16.0.5"
    )
    excluded_host = make_asset(
        eng.client_admin,
        eng.client,
        name="Legacy API",
        ip_address=None,
        hostname="legacy.api.acme.example",
    )
    wildcard = make_asset(
        eng.lead,
        eng.client,
        name="Orders API",
        ip_address=None,
        hostname="orders.api.acme.example",
        asset_type="api",
    )
    no_id = make_asset(
        eng.client_admin,
        eng.client,
        name="Laptop",
        hostname=None,
        ip_address=None,
        asset_type="workstation",
    )
    not_listed = make_asset(
        eng.client_admin, eng.client, name="Unlisted", ip_address="10.0.0.20", hostname=None
    )

    gate = eng.lead.get(f"/audits/{aid}/active-testing-eligibility").json()
    assert gate["allowed"] is False and gate["scanners_available"] is False
    assert {c["code"]: c["passed"] for c in gate["checks"]} == {
        "audit_status": False,
        "scope_approved": True,
        "authorization_valid": False,
        "organizations_active": True,
    }

    listed = [in_scope, excluded, outside, excluded_host, wildcard, no_id]
    approved_authorization(eng, aid, [a["id"] for a in listed])
    for target in ("PENDING_APPROVAL", "APPROVED"):
        transition(eng.lead, aid, target)
    # Approved but not yet started: still no active testing.
    gate = eng.lead.get(f"/audits/{aid}/active-testing-eligibility").json()
    assert gate["allowed"] is False
    transition(eng.lead, aid, "IN_PROGRESS")

    # Sprint 03: declaring assets is not proof of control -> denied until proven.
    r = eng.lead.get(
        f"/audits/{aid}/active-testing-eligibility", params={"asset_id": in_scope["id"]}
    ).json()
    assert [c["code"] for c in r["checks"] if not c["passed"]] == ["asset_control_verified"]
    prove_asset_control(
        eng, privileged, monkeypatch, aid, "acme.example", ["10.0.0.0/24", "172.16.0.0/24"]
    )

    gate = eng.client_user.get(f"/audits/{aid}/active-testing-eligibility").json()
    assert gate["allowed"] is True
    per_asset = {a["asset_name"]: a for a in gate["assets"]}
    assert per_asset["Portal web server"]["allowed"] is True
    assert per_asset["Orders API"]["allowed"] is True
    assert per_asset["Excluded"]["failed_checks"] == ["asset_not_excluded"]
    assert per_asset["Legacy API"]["failed_checks"] == ["asset_not_excluded"]
    assert per_asset["Outside"]["failed_checks"] == ["asset_in_scope"]
    assert set(per_asset["Laptop"]["failed_checks"]) == {
        "asset_has_identifier",
        "asset_in_scope",
        "asset_not_excluded",
        "asset_control_verified",  # Sprint 03: nothing to prove control of
    }

    r = eng.lead.get(
        f"/audits/{aid}/active-testing-eligibility", params={"asset_id": not_listed["id"]}
    ).json()
    assert r["allowed"] is False
    assert [c["code"] for c in r["checks"] if not c["passed"]] == ["asset_authorized"]

    # The service entry point future scanners must use.
    audit = db.get(Audit, aid)
    assert audit is not None
    ok = testing_gate.require_active_testing_allowed(db, audit, db.get(Asset, in_scope["id"]))
    assert ok.allowed
    with pytest.raises(AppError) as exc:
        testing_gate.require_active_testing_allowed(db, audit, db.get(Asset, outside["id"]))
    assert exc.value.code == "testing.not_authorized"

    # A newly approved scope is not covered by the old authorization -> blocked again.
    v = eng.lead.post(f"/audits/{aid}/scope/versions", json={"change_summary": "More"}).json()
    eng.lead.post(f"/audits/{aid}/scope/versions/{v['id']}/submit")
    eng.client_admin.post(f"/audits/{aid}/scope/versions/{v['id']}/approve", json={})
    gate = eng.lead.get(f"/audits/{aid}/active-testing-eligibility").json()
    assert gate["allowed"] is False and gate["assets"] == []


# ---------------------------------------------------------------------------
# Uploads
# ---------------------------------------------------------------------------


@pytest.fixture
def draft_authorization(eng: Engagement) -> tuple[str, str]:
    aid = create_audit(eng)["id"]
    approve_scope(eng, aid)
    asset = make_asset(eng.client_admin, eng.client)
    r = eng.lead.post(
        f"/audits/{aid}/authorizations",
        json={
            "client_signatory_name": "Maria Ionescu",
            "provider_responsible_user_id": str(eng.lead.user.id),
            "issued_on": str(today()),
            "valid_from": str(today()),
            "valid_until": str(today() + timedelta(days=5)),
            "asset_ids": [asset["id"]],
        },
    )
    return aid, r.json()["id"]


def test_upload_validation(eng: Engagement, draft_authorization, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    aid, auth_id = draft_authorization
    url = f"/audits/{aid}/authorizations/{auth_id}/documents"

    def up(name: str, data: bytes, ctype: str = "application/pdf"):  # type: ignore[no-untyped-def]
        return eng.lead.post(url, files={"file": (name, data, ctype)})

    cases = [
        (up("malware.pdf", b"MZ\x90\x00 executable"), 415, "upload.type_not_allowed"),
        (up("image.pdf", b"\x89PNG\r\n\x1a\n...."), 415, "upload.type_not_allowed"),
        (up("letter.exe", PDF, "application/octet-stream"), 415, "upload.type_not_allowed"),
        (up("letter.pdf", b""), 422, "upload.empty"),
        (
            up(
                "letter.pdf", PDF.replace(b"/Catalog", b"/Catalog /OpenAction << /S /JavaScript >>")
            ),
            422,
            "upload.active_content",
        ),
    ]
    for response, code, err in cases:
        assert response.status_code == code, response.text
        assert response.json()["error"]["code"] == err

    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "upload_max_bytes", 1024)
    r = up("big.pdf", PDF + b"0" * 2048)
    assert r.status_code == 413 and r.json()["error"]["code"] == "upload.too_large"
    monkeypatch.undo()

    # Accepted: PNG and JPEG scans; the declared Content-Type is ignored.
    r = up("scan.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 32, "text/html")
    assert r.status_code == 201
    assert r.json()["documents"][0]["content_type"] == "image/png"
    r = up("../../etc/passwd.pdf", PDF)
    assert r.status_code == 201
    doc = r.json()["documents"][0]
    assert doc["filename"] == "passwd.pdf" and len(doc["sha256"]) == 64

    download = eng.client_user.get(
        f"/audits/{aid}/authorizations/{auth_id}/documents/{doc['id']}/download"
    )
    assert download.status_code == 200 and download.content == PDF
    assert download.headers["content-disposition"].startswith("attachment;")
    assert "sandbox" in download.headers["content-security-policy"]
    assert download.headers["content-type"] == "application/pdf"


def test_documents_are_not_reachable_across_tenants(
    eng: Engagement, draft_authorization, make_org, privileged
) -> None:  # type: ignore[no-untyped-def]
    aid, auth_id = draft_authorization
    doc = eng.lead.post(
        f"/audits/{aid}/authorizations/{auth_id}/documents",
        files={"file": ("a.pdf", PDF, "application/pdf")},
    ).json()["documents"][0]
    path = f"/audits/{aid}/authorizations/{auth_id}/documents/{doc['id']}/download"
    stranger = privileged(make_org(OrganizationKind.CLIENT), Role.CLIENT_ADMIN)
    assert stranger.get(path).status_code == 404
    other_audit = create_audit(eng, title="Other")["id"]
    wrong_parent = f"/audits/{other_audit}/authorizations/{auth_id}/documents/{doc['id']}/download"
    assert eng.lead.get(wrong_parent).status_code == 404


# ---------------------------------------------------------------------------
# Tenant isolation & roles
# ---------------------------------------------------------------------------


def test_audit_tenant_isolation(eng: Engagement, make_org, privileged, client) -> None:
    aid = create_audit(eng)["id"]
    other_client = make_org(OrganizationKind.CLIENT)
    other_provider = make_org(OrganizationKind.PROVIDER)
    outsiders = [
        privileged(other_client, Role.CLIENT_ADMIN),
        privileged(other_provider, Role.LEAD_AUDITOR),
    ]
    for s in outsiders:
        for path in (
            f"/audits/{aid}",
            f"/audits/{aid}/history",
            f"/audits/{aid}/scope/versions",
            f"/audits/{aid}/authorizations",
            f"/audits/{aid}/active-testing-eligibility",
        ):
            assert s.get(path).status_code == 404, path
        assert s.patch(f"/audits/{aid}", json={"title": "Hijack"}).status_code == 404
        assert transition(s, aid, "CANCELLED", "x").status_code == 404
        assert s.post(f"/audits/{aid}/scope/versions", json=SCOPE).status_code == 404
        assert s.get("/audits").json()["total"] == 0
    assert client.get("/api/v1/audits").status_code == 401


def test_platform_admin_is_read_only_on_audits(eng: Engagement, privileged) -> None:
    aid = create_audit(eng)["id"]
    admin = privileged(None, None, platform_admin=True)
    detail = admin.get(f"/audits/{aid}").json()
    assert detail["viewer_side"] == "platform"
    assert not any(detail["permissions"].values())
    assert transition(admin, aid, "CANCELLED", "x").status_code == 403
    assert admin.post(f"/audits/{aid}/scope/versions", json=SCOPE).status_code == 403


def test_provider_client_links(eng: Engagement, make_org, privileged) -> None:
    admin = privileged(None, None, platform_admin=True)
    new_client = make_org(OrganizationKind.CLIENT, name="New Client")
    path = f"/organizations/{eng.provider.id}/clients"
    assert (
        eng.lead.post(path, json={"client_organization_id": str(new_client.id)}).status_code == 403
    )
    r = admin.post(path, json={"client_organization_id": str(new_client.id)})
    assert r.status_code == 201 and r.json()["name"] == "New Client"
    assert admin.post(path, json={"client_organization_id": str(new_client.id)}).status_code == 409
    r = admin.post(
        f"/organizations/{new_client.id}/clients",
        json={"client_organization_id": str(eng.client.id)},
    )
    assert r.status_code == 422
    names = [o["name"] for o in eng.lead.get(path).json()]
    assert names == ["Acme Client", "New Client"]
    assert eng.client_user.get(path).status_code == 404  # not a member of the provider


def test_error_messages_are_localised(eng: Engagement) -> None:
    aid = create_audit(eng)["id"]
    body = {"to_status": "COMPLETED"}
    ro = eng.lead.post(f"/audits/{aid}/transitions", json=body)
    en = eng.lead.client.post(
        f"/api/v1/audits/{aid}/transitions",
        json=body,
        headers={**eng.lead.headers(), "Accept-Language": "en"},
    )
    assert ro.json()["error"]["message"] == "Tranziția de la DRAFT la COMPLETED nu este permisă."
    assert en.json()["error"]["message"] == "The transition from DRAFT to COMPLETED is not allowed."


def test_status_enum_is_complete() -> None:
    assert [s.value for s in AuditStatus] == [
        "DRAFT",
        "PENDING_APPROVAL",
        "APPROVED",
        "IN_PROGRESS",
        "EVIDENCE_COLLECTION",
        "REVIEW",
        "COMPLETED",
        "CANCELLED",
    ]
