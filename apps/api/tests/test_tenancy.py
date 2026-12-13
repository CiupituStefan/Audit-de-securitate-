import pyotp
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.rbac import OrganizationKind, Role
from app.models import AuditEvent
from tests.conftest import LoggedIn


def test_member_cannot_access_other_tenant(make_org, make_user, login) -> None:
    org_a, org_b = make_org(), make_org()
    user = make_user(org_a, Role.CLIENT_USER)
    s: LoggedIn = login(user)
    assert s.get(f"/organizations/{org_a.id}").status_code == 200
    # Another tenant is indistinguishable from a non-existent one.
    r = s.get(f"/organizations/{org_b.id}")
    assert r.status_code == 404
    assert s.get(f"/organizations/{org_b.id}/dashboard").status_code == 404
    listed = [o["id"] for o in s.get("/organizations").json()]
    assert listed == [str(org_a.id)]


def test_permission_denied_is_audited(make_org, make_user, login, db: Session) -> None:
    org = make_org()
    user = make_user(org, Role.CLIENT_USER)
    s: LoggedIn = login(user)
    r = s.get(f"/organizations/{org.id}/members")
    assert r.status_code == 403
    denied = db.scalars(select(AuditEvent).where(AuditEvent.action == "authz.denied")).all()
    assert any(e.actor_user_id == user.id and e.organization_id == org.id for e in denied)


def test_client_admin_manages_members_within_rules(make_org, make_user, login) -> None:
    org = make_org()
    secret = pyotp.random_base32()
    admin = make_user(org, Role.CLIENT_ADMIN, mfa_secret=secret)
    s: LoggedIn = login(admin, mfa_secret=secret)
    payload = {
        "email": "New.Person@Example.com",
        "full_name": "New Person",
        "role": "client_user",
        "locale": "en",
        "initial_password": "Initial-Passw0rd!",
    }
    r = s.post(f"/organizations/{org.id}/members", json=payload)
    assert r.status_code == 201, r.text
    assert r.json()["email"] == "new.person@example.com"
    assert s.post(f"/organizations/{org.id}/members", json=payload).status_code == 409

    # Auditor roles are not valid inside a client organisation.
    bad_role = {**payload, "email": "a@example.com", "role": "auditor"}
    assert s.post(f"/organizations/{org.id}/members", json=bad_role).status_code == 422
    # Client admins cannot grant org_admin.
    escalate = {**payload, "email": "b@example.com", "role": "org_admin"}
    assert s.post(f"/organizations/{org.id}/members", json=escalate).status_code == 403

    members = s.get(f"/organizations/{org.id}/members").json()
    assert {m["email"] for m in members} == {admin.email, "new.person@example.com"}


def test_cannot_add_members_to_other_tenant(make_org, make_user, login) -> None:
    org_a, org_b = make_org(), make_org()
    secret = pyotp.random_base32()
    admin = make_user(org_a, Role.CLIENT_ADMIN, mfa_secret=secret)
    s: LoggedIn = login(admin, mfa_secret=secret)
    r = s.post(
        f"/organizations/{org_b.id}/members",
        json={
            "email": "x@example.com",
            "full_name": "X Y",
            "role": "client_user",
            "initial_password": "Initial-Passw0rd!",
        },
    )
    assert r.status_code == 404


def test_only_platform_admin_creates_organizations(make_org, make_user, login, client) -> None:
    org = make_org()
    secret = pyotp.random_base32()
    admin = make_user(org, Role.CLIENT_ADMIN, mfa_secret=secret)
    s: LoggedIn = login(admin, mfa_secret=secret)
    body = {
        "name": "Primăria Exemplu",
        "slug": "primaria-exemplu",
        "kind": "client",
        "country_code": "ro",
    }
    assert s.post("/organizations", json=body).status_code == 403
    client.cookies.clear()

    p_secret = pyotp.random_base32()
    platform = make_user(platform_admin=True, mfa_secret=p_secret)
    p: LoggedIn = login(platform, mfa_secret=p_secret)
    r = p.post("/organizations", json=body)
    assert r.status_code == 201, r.text
    assert r.json()["country_code"] == "RO"
    assert p.post("/organizations", json=body).status_code == 409
    assert p.post("/organizations", json={**body, "slug": "Bad Slug!"}).status_code == 422
    # Platform admin can open any tenant.
    assert p.get(f"/organizations/{org.id}").status_code == 200


def test_platform_admin_requires_mfa(make_user, login) -> None:
    s: LoggedIn = login(make_user(platform_admin=True, mfa=False))
    assert s.body["status"] == "mfa_enrollment_required"
    assert s.get("/organizations").status_code == 403


def test_dashboard_reports_real_stored_figures(make_org, make_user, login, client) -> None:
    org = make_org(OrganizationKind.PROVIDER)
    secret = pyotp.random_base32()
    lead = make_user(org, Role.LEAD_AUDITOR, mfa_secret=secret)
    make_user(org, Role.AUDITOR, mfa=False)  # member without MFA (must enrol at first sign-in)
    client.post("/api/v1/auth/login", json={"email": lead.email, "password": "wrong"})
    s: LoggedIn = login(lead, mfa_secret=secret)
    d = s.get(f"/organizations/{org.id}/dashboard").json()
    assert d["member_count"] == 2
    assert d["members_without_mfa"] == 1
    assert d["failed_logins_24h"] == 1
    # R34: a client user without MFA is counted as well (no role is exempt).
    client_org = make_org(OrganizationKind.CLIENT)
    csecret = pyotp.random_base32()
    cadmin = make_user(client_org, Role.CLIENT_ADMIN, mfa_secret=csecret)
    make_user(client_org, Role.CLIENT_USER, mfa=False)
    cs: LoggedIn = login(cadmin, mfa_secret=csecret)
    assert cs.get(f"/organizations/{client_org.id}/dashboard").json()["members_without_mfa"] == 1
    assert d["role"] == "lead_auditor"


def test_audit_events_scoped_to_tenant(make_org, make_user, login) -> None:
    org_a, org_b = make_org(), make_org()
    sa, sb = pyotp.random_base32(), pyotp.random_base32()
    admin_a = make_user(org_a, Role.CLIENT_ADMIN, mfa_secret=sa)
    make_user(org_b, Role.CLIENT_ADMIN, mfa_secret=sb)
    s: LoggedIn = login(admin_a, mfa_secret=sa)
    s.post(
        f"/organizations/{org_a.id}/members",
        json={
            "email": "m@example.com",
            "full_name": "M N",
            "role": "viewer",
            "initial_password": "Initial-Passw0rd!",
        },
    )
    events = s.get(f"/organizations/{org_a.id}/audit-events").json()
    assert any(e["action"] == "membership.create" for e in events)
    assert s.get(f"/organizations/{org_b.id}/audit-events").status_code == 404


def test_tenant_log_includes_members_auth_events_but_not_other_tenants(
    make_org, make_user, login, client, db: Session
) -> None:
    from app.services.audit import record_event

    org_a, org_b = make_org(), make_org()
    sa = pyotp.random_base32()
    admin_a = make_user(org_a, Role.CLIENT_ADMIN, mfa_secret=sa)
    shared = make_user(org_a, Role.CLIENT_USER)
    # The shared user is also a member of org B; org-B-scoped events must stay in B.
    from app.models import Membership

    db.add(Membership(user_id=shared.id, organization_id=org_b.id, role=Role.CLIENT_USER))
    record_event(
        db,
        action="org_b.private_thing",
        outcome="success",
        actor_user_id=shared.id,
        organization_id=org_b.id,
    )
    db.flush()
    login(shared)  # account-level auth.login event (organization_id NULL)
    client.cookies.clear()

    s: LoggedIn = login(admin_a, mfa_secret=sa)
    actions = [
        (e["action"], e["actor_email"])
        for e in s.get(f"/organizations/{org_a.id}/audit-events?limit=200").json()
    ]
    assert ("auth.login", shared.email) in actions
    assert all(a != "org_b.private_thing" for a, _ in actions)
