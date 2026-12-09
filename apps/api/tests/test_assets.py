"""Sprint 02 — asset inventory, declared vs verified data, and DB-level tenant isolation."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.rbac import OrganizationKind, Role
from app.models import Asset, AuthorizationAsset
from tests.test_audits import (
    Engagement,
    approve_scope,
    approved_authorization,
    create_audit,
    eng,  # noqa: F401  (fixture)
    link,
    make_asset,
    privileged,  # noqa: F401  (fixture)
)


def test_asset_crud_source_and_validation(eng: Engagement) -> None:  # noqa: F811
    base = f"/organizations/{eng.client.id}/assets"
    declared = make_asset(
        eng.client_admin,
        eng.client,
        owner_name="IT Ops",
        owner_email="itops@acme.example.com",
        operating_system="Ubuntu 24.04",
    )
    assert declared["source"] == "client_declared"
    assert declared["verification_status"] == "unverified"
    assert declared["last_verified_at"] is None
    documented = make_asset(
        eng.auditor,
        eng.client,
        name="Core switch",
        asset_type="network_device",
        hostname="sw-core-01",
        ip_address="10.0.0.1",
    )
    assert documented["source"] == "auditor_documented"

    # The client cannot claim technical discovery; source is never taken from input.
    payload = {"name": "Fake", "asset_type": "server", "environment": "test", "criticality": "low"}
    r = eng.client_admin.post(base, json={**payload, "source": "technical_discovery"})
    assert r.status_code == 422
    r = eng.client_admin.post(base, json={**payload, "verification_status": "verified"})
    assert r.status_code == 422

    for bad in (
        {"ip_address": "10.0.0.300"},
        {"hostname": "bad host name"},
        {"asset_type": "toaster"},
        {"environment": "staging"},
        {"criticality": "extreme"},
        {"owner_email": "not-an-email"},
        {"name": ""},
    ):
        assert eng.client_admin.post(base, json={**payload, **bad}).status_code == 422, bad
    assert eng.client_user.post(base, json=payload).status_code == 403
    v6 = make_asset(
        eng.client_admin, eng.client, name="IPv6 host", hostname=None, ip_address="2001:DB8::0001"
    )
    assert v6["ip_address"] == "2001:db8::1"

    r = eng.client_admin.patch(
        f"{base}/{declared['id']}", json={"criticality": "critical", "description": "Public portal"}
    )
    assert r.status_code == 200 and r.json()["criticality"] == "critical"
    assert (
        eng.client_admin.patch(f"{base}/{declared['id']}", json={"name": None}).status_code == 422
    )
    assert eng.client_user.get(f"{base}/{declared['id']}").json()["description"] == "Public portal"


def test_asset_verification_is_provider_only_and_resets(eng: Engagement) -> None:  # noqa: F811
    base = f"/organizations/{eng.client.id}/assets"
    asset = make_asset(eng.client_admin, eng.client)
    verify = f"{base}/{asset['id']}/verification"
    assert eng.client_admin.post(verify, json={"method": "Trust me"}).status_code == 403
    assert eng.auditor.post(verify, json={"method": ""}).status_code == 422
    r = eng.auditor.post(verify, json={"method": "Configuration reviewed on site with IT"})
    assert r.status_code == 200
    body = r.json()
    assert body["verification_status"] == "verified" and body["last_verified_at"]
    assert body["source"] == "client_declared"  # still declared by the client

    # Non-technical edits keep the verification; technical edits reset it.
    r = eng.client_admin.patch(f"{base}/{asset['id']}", json={"owner_name": "New owner"})
    assert r.json()["verification_status"] == "verified"
    r = eng.client_admin.patch(f"{base}/{asset['id']}", json={"ip_address": "10.0.0.11"})
    assert r.json()["verification_status"] == "unverified"
    assert r.json()["last_verified_at"] is None and r.json()["verification_method"] is None


def test_asset_list_search_filters_pagination(eng: Engagement) -> None:  # noqa: F811
    base = f"/organizations/{eng.client.id}/assets"
    make_asset(
        eng.client_admin,
        eng.client,
        name="Alpha DB",
        asset_type="database",
        hostname="db01",
        ip_address="10.0.0.5",
        environment="test",
    )
    make_asset(
        eng.client_admin,
        eng.client,
        name="Beta API",
        asset_type="api",
        hostname="api.acme.example",
        ip_address=None,
    )
    gamma = make_asset(
        eng.client_admin,
        eng.client,
        name="Gamma laptop",
        asset_type="workstation",
        hostname=None,
        ip_address=None,
        criticality="low",
    )
    eng.auditor.post(f"{base}/{gamma['id']}/verification", json={"method": "Physical check"})

    page = eng.client_user.get(base, params={"page_size": 2}).json()
    assert page["total"] == 3 and [a["name"] for a in page["items"]] == ["Alpha DB", "Beta API"]
    assert len(eng.client_user.get(base, params={"page_size": 2, "page": 2}).json()["items"]) == 1
    assert eng.client_user.get(base, params={"q": "10.0.0.5"}).json()["total"] == 1
    assert eng.client_user.get(base, params={"q": "ACME"}).json()["total"] == 1
    assert eng.client_user.get(base, params={"asset_type": "api"}).json()["total"] == 1
    assert eng.client_user.get(base, params={"environment": "test"}).json()["total"] == 1
    assert eng.client_user.get(base, params={"criticality": "low"}).json()["total"] == 1
    r = eng.client_user.get(base, params={"verification_status": "verified"}).json()
    assert [a["name"] for a in r["items"]] == ["Gamma laptop"]
    assert eng.client_user.get(base, params={"asset_type": "toaster"}).status_code == 422


def test_assets_associated_with_audit(eng: Engagement, make_org, db: Session) -> None:  # noqa: F811
    base = f"/organizations/{eng.client.id}/assets"
    aid = create_audit(eng)["id"]
    asset = make_asset(eng.client_admin, eng.client, audit_id=aid)
    assert asset["audit_id"] == aid
    make_asset(eng.client_admin, eng.client, name="Unrelated")
    assert eng.lead.get(base, params={"audit_id": aid}).json()["total"] == 1

    # Audit of another client cannot be attached.
    other_client = make_org(OrganizationKind.CLIENT)
    link(db, eng.provider, other_client)
    other_audit = create_audit(eng, client_organization_id=str(other_client.id))["id"]
    r = eng.client_admin.patch(f"{base}/{asset['id']}", json={"audit_id": other_audit})
    assert r.status_code == 422 and r.json()["error"]["code"] == "asset.invalid_audit"
    assert (
        eng.client_admin.patch(
            f"{base}/{asset['id']}", json={"audit_id": str(uuid.uuid4())}
        ).status_code
        == 422
    )
    # Asset events show up in the engagement history.
    actions = [h["action"] for h in eng.lead.get(f"/audits/{aid}/history").json()]
    assert "asset.create" in actions


def test_inventory_tenant_isolation(eng: Engagement, make_org, privileged, db: Session) -> None:  # noqa: F811
    asset = make_asset(eng.client_admin, eng.client)
    base = f"/organizations/{eng.client.id}/assets"
    other_client = make_org(OrganizationKind.CLIENT)
    unlinked_provider = make_org(OrganizationKind.PROVIDER)
    strangers = [
        privileged(other_client, Role.CLIENT_ADMIN),
        privileged(unlinked_provider, Role.LEAD_AUDITOR),
    ]
    for s in strangers:
        assert s.get(base).status_code == 404
        assert s.get(f"{base}/{asset['id']}").status_code == 404
        assert s.patch(f"{base}/{asset['id']}", json={"name": "Owned"}).status_code == 404
        assert (
            s.post(f"{base}/{asset['id']}/verification", json={"method": "x" * 5}).status_code
            == 404
        )
        assert (
            s.post(
                base,
                json={
                    "name": "Plant",
                    "asset_type": "server",
                    "environment": "test",
                    "criticality": "low",
                },
            ).status_code
            == 404
        )
    # The asset id cannot be reached through another organisation's path either.
    own_other = privileged(other_client, Role.CLIENT_ADMIN)
    assert (
        own_other.get(f"/organizations/{other_client.id}/assets/{asset['id']}").status_code == 404
    )
    # Provider orgs have no inventory endpoint.
    assert eng.lead.get(f"/organizations/{eng.provider.id}/assets").status_code == 404
    # A linked provider sees the client's inventory.
    assert eng.lead.get(base).json()["total"] == 1


def test_database_enforces_same_tenant_references(eng: Engagement, make_org, db: Session) -> None:  # noqa: F811
    """Composite foreign keys reject cross-tenant references even if the API were bypassed."""
    aid = create_audit(eng)["id"]
    other_client = make_org(OrganizationKind.CLIENT)

    with pytest.raises(IntegrityError), db.begin_nested():
        db.add(
            Asset(
                organization_id=other_client.id,
                audit_id=uuid.UUID(aid),
                name="x",
                asset_type="server",
                environment="test",
                criticality="low",
                source="client_declared",
            )
        )
        db.flush()

    approve_scope(eng, aid)
    own = make_asset(eng.client_admin, eng.client)
    authorization = approved_authorization(eng, aid, [own["id"]])
    foreign = Asset(
        organization_id=other_client.id,
        name="Foreign",
        asset_type="server",
        environment="test",
        criticality="low",
        source="client_declared",
    )
    db.add(foreign)
    db.flush()
    with pytest.raises(IntegrityError), db.begin_nested():
        db.add(
            AuthorizationAsset(
                authorization_id=uuid.UUID(authorization["id"]),
                asset_id=foreign.id,
                client_organization_id=eng.client.id,
            )
        )
        db.flush()
    with pytest.raises(IntegrityError), db.begin_nested():
        db.add(
            AuthorizationAsset(
                authorization_id=uuid.UUID(authorization["id"]),
                asset_id=foreign.id,
                client_organization_id=other_client.id,
            )
        )
        db.flush()


def test_audits_require_a_provider_client_link_in_the_database(
    make_org, make_user, db: Session
) -> None:
    from app.models import Audit

    provider = make_org(OrganizationKind.PROVIDER)
    client = make_org(OrganizationKind.CLIENT)
    lead = make_user(provider, Role.LEAD_AUDITOR)
    with pytest.raises(IntegrityError), db.begin_nested():
        db.add(
            Audit(
                reference="AUD-X",
                title="Unlinked",
                provider_organization_id=provider.id,
                client_organization_id=client.id,
                lead_auditor_id=lead.id,
            )
        )
        db.flush()


def test_inventory_permissions_reflect_side(eng: Engagement, make_org, privileged) -> None:  # noqa: F811
    url = f"/organizations/{eng.client.id}/assets/permissions"
    assert eng.client_admin.get(url).json() == {"manage": True, "verify": False}
    assert eng.auditor.get(url).json() == {"manage": True, "verify": True}
    assert eng.client_user.get(url).json() == {"manage": False, "verify": False}
    stranger = privileged(make_org(OrganizationKind.CLIENT), Role.CLIENT_ADMIN)
    assert stranger.get(url).status_code == 404
