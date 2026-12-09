"""Sprint 03 — audit teams, platform administration, member management, rate limits."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import TeamRole
from app.core.config import get_settings
from app.core.rbac import TEAM_ROLE_PERMISSIONS, OrganizationKind, Permission, Role
from app.models import AuditEvent, Membership, User, UserSession
from tests.conftest import LoggedIn
from tests.test_audits import (  # noqa: F401  (pytest fixtures)
    SCOPE,
    Engagement,
    approve_scope,
    approved_authorization,
    create_audit,
    eng,
    make_asset,
    privileged,
    transition,
)


def team(eng: Engagement, aid: str) -> dict[str, dict[str, Any]]:
    return {m["user"]["id"]: m for m in eng.lead.get(f"/audits/{aid}/team").json()}


def add(s: LoggedIn, aid: str, user_id: object, role: str):  # type: ignore[no-untyped-def]
    return s.post(f"/audits/{aid}/team", json={"user_id": str(user_id), "role": role})


# ---------------------------------------------------------------------------
# Teams
# ---------------------------------------------------------------------------


def test_team_role_matrix_is_explicit() -> None:
    assert set(TEAM_ROLE_PERMISSIONS) == set(TeamRole)
    assert TEAM_ROLE_PERMISSIONS[TeamRole.OBSERVER] == frozenset()
    assert TEAM_ROLE_PERMISSIONS[TeamRole.REVIEWER] == frozenset({Permission.AUDIT_REVIEW})
    # No team role carries a client-side approval right.
    for perms in TEAM_ROLE_PERMISSIONS.values():
        assert Permission.SCOPE_APPROVE not in perms
        assert Permission.AUTHORIZATION_APPROVE not in perms


def test_lead_is_team_member_and_changes_with_audit(eng: Engagement) -> None:
    aid = create_audit(eng)["id"]
    members = team(eng, aid)
    assert members[str(eng.lead.user.id)]["role"] == "lead_auditor"
    r = eng.lead.patch(f"/audits/{aid}", json={"lead_auditor_id": str(eng.auditor.user.id)})
    assert r.status_code == 200
    members = team(eng, aid)
    assert members[str(eng.auditor.user.id)]["role"] == "lead_auditor"
    assert members[str(eng.lead.user.id)]["role"] == "auditor"  # demoted, kept on team
    # The lead role cannot be assigned through the team endpoints.
    assert add(eng.lead, aid, eng.lead.user.id, "lead_auditor").status_code == 422


def test_team_roles_grant_explicit_rights_to_org_auditors(eng: Engagement, privileged: Any) -> None:
    aid = create_audit(eng)["id"]
    observer = privileged(eng.provider, Role.AUDITOR)
    member = privileged(eng.provider, Role.AUDITOR)
    # Not on the team: an org auditor cannot draft the scope.
    assert member.post(f"/audits/{aid}/scope/versions", json=SCOPE).status_code == 403
    assert add(eng.lead, aid, observer.user.id, "observer").status_code == 201
    assert add(eng.lead, aid, member.user.id, "auditor").status_code == 201
    assert observer.get(f"/audits/{aid}").json()["permissions"]["manage_scope"] is False
    assert observer.post(f"/audits/{aid}/scope/versions", json=SCOPE).status_code == 403
    detail = member.get(f"/audits/{aid}").json()
    assert detail["permissions"]["manage_scope"] is True
    assert detail["permissions"]["manage"] is False
    assert member.post(f"/audits/{aid}/scope/versions", json=SCOPE).status_code == 201
    # Team auditors cannot manage the team nor record authorizations.
    assert add(member, aid, observer.user.id, "reviewer").status_code == 403
    assert detail["permissions"]["manage_authorization"] is False


def test_nobody_changes_their_own_team_role(eng: Engagement, privileged: Any) -> None:
    aid = create_audit(eng)["id"]
    admin = privileged(eng.provider, Role.ORG_ADMIN)
    # Even an org admin cannot make themselves the reviewer.
    r = add(admin, aid, admin.user.id, "reviewer")
    assert r.status_code == 403 and r.json()["error"]["code"] == "team.self_change"
    lead_row = team(eng, aid)[str(eng.lead.user.id)]
    r = admin.patch(f"/audits/{aid}/team/{lead_row['id']}", json={"role": "reviewer"})
    assert r.status_code == 409  # the lead row is immutable here
    assert eng.lead.client.delete(
        f"/api/v1/audits/{aid}/team/{lead_row['id']}", headers=eng.lead.headers()
    ).status_code in (403, 409)


def test_team_members_must_belong_to_the_provider(eng: Engagement, privileged: Any) -> None:
    aid = create_audit(eng)["id"]
    r = add(eng.lead, aid, eng.client_admin.user.id, "observer")
    assert r.status_code == 422 and r.json()["error"]["code"] == "team.invalid_member"
    viewer = privileged(eng.provider, Role.VIEWER)
    assert add(eng.lead, aid, viewer.user.id, "reviewer").status_code == 422
    assert add(eng.lead, aid, viewer.user.id, "observer").status_code == 201
    assert add(eng.lead, aid, viewer.user.id, "observer").status_code == 409


def test_completion_requires_independent_reviewer(eng: Engagement, privileged: Any) -> None:
    aid = create_audit(eng)["id"]
    approve_scope(eng, aid)
    asset = make_asset(eng.client_admin, eng.client)
    approved_authorization(eng, aid, [asset["id"]])
    for target in ("PENDING_APPROVAL", "APPROVED", "IN_PROGRESS", "EVIDENCE_COLLECTION", "REVIEW"):
        assert transition(eng.lead, aid, target).status_code == 200
    admin = privileged(eng.provider, Role.ORG_ADMIN)
    # Org admin without the reviewer team role cannot complete either.
    assert transition(admin, aid, "COMPLETED").status_code == 403
    assert "COMPLETED" not in eng.lead.get(f"/audits/{aid}").json()["allowed_transitions"]
    reviewer = privileged(eng.provider, Role.AUDITOR)
    add(eng.lead, aid, reviewer.user.id, "reviewer")
    detail = reviewer.get(f"/audits/{aid}").json()
    assert detail["permissions"]["review"] is True and detail["allowed_transitions"] == [
        "COMPLETED"
    ]
    # A reviewer cannot move the audit in other ways.
    assert transition(reviewer, aid, "EVIDENCE_COLLECTION").status_code == 403
    assert transition(reviewer, aid, "COMPLETED").status_code == 200


def test_reviewer_who_becomes_lead_loses_review(eng: Engagement, privileged: Any) -> None:
    aid = create_audit(eng)["id"]
    add(eng.lead, aid, eng.auditor.user.id, "reviewer")
    assert eng.auditor.get(f"/audits/{aid}").json()["permissions"]["review"] is True
    eng.lead.patch(f"/audits/{aid}", json={"lead_auditor_id": str(eng.auditor.user.id)})
    assert eng.auditor.get(f"/audits/{aid}").json()["permissions"]["review"] is False


# ---------------------------------------------------------------------------
# Membership management & invitations
# ---------------------------------------------------------------------------


def test_member_role_change_rules(eng: Engagement, privileged: Any, db: Session) -> None:
    client_admin = eng.client_admin
    base = f"/organizations/{eng.client.id}/members"
    # No self-change.
    r = client_admin.patch(f"{base}/{client_admin.user.id}", json={"role": "client_user"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "membership.self_change"
    # client_admin cannot grant org_admin.
    target = eng.client_user.user.id
    assert client_admin.patch(f"{base}/{target}", json={"role": "org_admin"}).status_code == 403
    # Roles of another org kind are refused.
    assert client_admin.patch(f"{base}/{target}", json={"role": "auditor"}).status_code == 422
    r = client_admin.patch(f"{base}/{target}", json={"role": "client_admin"})
    assert r.status_code == 200 and r.json()["role"] == "client_admin"
    # Members without members:manage cannot change anything.
    viewer = privileged(eng.client, Role.CLIENT_USER)
    assert viewer.patch(f"{base}/{target}", json={"role": "viewer"}).status_code == 403


def test_deactivated_membership_loses_access(eng: Engagement) -> None:
    aid = create_audit(eng)["id"]
    base = f"/organizations/{eng.client.id}/members"
    assert eng.client_user.get(f"/audits/{aid}").status_code == 200
    r = eng.client_admin.patch(f"{base}/{eng.client_user.user.id}", json={"is_active": False})
    assert r.status_code == 200 and r.json()["membership_active"] is False
    # The session stays valid, but the deactivated membership grants nothing.
    assert eng.client_user.get(f"/audits/{aid}").status_code == 404
    assert eng.client_user.get(f"/organizations/{eng.client.id}").status_code == 404
    r = eng.client_admin.patch(f"{base}/{eng.client_user.user.id}", json={"is_active": True})
    assert eng.client_user.get(f"/audits/{aid}").status_code == 200


def test_last_org_admin_is_protected(make_org: Any, privileged: Any) -> None:
    org = make_org(OrganizationKind.CLIENT)
    a = privileged(org, Role.ORG_ADMIN)
    b = privileged(org, Role.ORG_ADMIN)
    base = f"/organizations/{org.id}/members"
    assert a.patch(f"{base}/{b.user.id}", json={"is_active": False}).status_code == 200
    # b deactivated: a is the last admin, and cannot touch themselves anyway; a platform
    # admin cannot remove the last active org admin either.
    admin = privileged(None, None, platform_admin=True)
    r = admin.patch(f"{base}/{a.user.id}", json={"role": "client_admin"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "membership.last_admin"


def test_invitation_creates_pending_member(eng: Engagement, db: Session) -> None:
    base = f"/organizations/{eng.client.id}"
    r = eng.client_admin.post(
        f"{base}/invitations",
        json={
            "email": "new.person@acme.example.com",
            "full_name": "New Person",
            "role": "client_user",
        },
    )
    assert r.status_code == 201, r.text
    assert r.json()["invitation_pending"] is True
    members = {m["email"]: m for m in eng.client_admin.get(f"{base}/members").json()}
    assert members["new.person@acme.example.com"]["invitation_pending"] is True
    # client_admin cannot invite an org_admin; duplicates are refused.
    r = eng.client_admin.post(
        f"{base}/invitations",
        json={"email": "boss@acme.example.com", "full_name": "Boss", "role": "org_admin"},
    )
    assert r.status_code == 403
    r = eng.client_admin.post(
        f"{base}/invitations",
        json={
            "email": "new.person@acme.example.com",
            "full_name": "New Again",
            "role": "client_user",
        },
    )
    assert r.status_code == 409
    assert (
        eng.client_user.post(
            f"{base}/invitations",
            json={"email": "x@acme.example.com", "full_name": "X Y", "role": "client_user"},
        ).status_code
        == 403
    )


# ---------------------------------------------------------------------------
# Platform administration
# ---------------------------------------------------------------------------


def test_admin_endpoints_require_platform_admin(eng: Engagement, privileged: Any) -> None:
    org_admin = privileged(eng.provider, Role.ORG_ADMIN)
    for path in ("/admin/organizations", "/admin/links", "/admin/users", "/admin/audit-events"):
        assert org_admin.get(path).status_code == 403, path
    assert (
        org_admin.post(
            "/admin/links",
            json={
                "provider_organization_id": str(eng.provider.id),
                "client_organization_id": str(eng.client.id),
            },
        ).status_code
        == 403
    )


def test_link_revocation_freezes_engagement(eng: Engagement, privileged: Any, db: Session) -> None:
    admin = privileged(None, None, platform_admin=True)
    aid = create_audit(eng)["id"]
    approve_scope(eng, aid)
    asset = make_asset(eng.client_admin, eng.client)
    auth_row = approved_authorization(eng, aid, [asset["id"]])
    link = next(
        x
        for x in admin.get("/admin/links", params={"organization_id": str(eng.client.id)}).json()
        if x["provider"]["id"] == str(eng.provider.id)
    )
    r = admin.post(f"/admin/links/{link['id']}/revoke", json={"reason": "Contract ended"})
    assert r.status_code == 200 and r.json()["revoked_at"]
    # Authorization revoked, audit read-only, client invisible for new audits.
    auths = eng.lead.get(f"/audits/{aid}/authorizations").json()
    assert next(a for a in auths if a["id"] == auth_row["id"])["status"] == "REVOKED"
    assert eng.lead.patch(f"/audits/{aid}", json={"title": "Changed"}).status_code == 403
    assert eng.lead.post(f"/audits/{aid}/scope/versions", json=SCOPE).status_code == 403
    assert eng.lead.get(f"/audits/{aid}").status_code == 200  # history stays readable
    body = {
        "provider_organization_id": str(eng.provider.id),
        "client_organization_id": str(eng.client.id),
        "title": "New audit",
        "lead_auditor_id": str(eng.lead.user.id),
    }
    assert eng.lead.post("/audits", json=body).status_code == 404
    # Re-linking reactivates the engagement.
    r = admin.post(
        "/admin/links",
        json={
            "provider_organization_id": str(eng.provider.id),
            "client_organization_id": str(eng.client.id),
        },
    )
    assert r.status_code == 201 and r.json()["revoked_at"] is None
    assert eng.lead.post("/audits", json=body).status_code == 201
    actions = [e["action"] for e in admin.get("/admin/audit-events").json()]
    assert "organization.client_unlink" in actions
    assert "organization.client_link_reactivate" in actions


def test_user_deactivation_revokes_sessions(eng: Engagement, privileged: Any, db: Session) -> None:
    admin = privileged(None, None, platform_admin=True)
    target = eng.client_user
    assert target.get("/auth/session").status_code == 200
    r = admin.post(f"/admin/users/{target.user.id}/deactivate")
    assert r.status_code == 200 and r.json()["is_active"] is False
    assert target.get("/auth/session").status_code == 401
    active = db.scalars(
        select(UserSession).where(
            UserSession.user_id == target.user.id, UserSession.revoked_at.is_(None)
        )
    ).all()
    assert active == []
    assert admin.post(f"/admin/users/{admin.user.id}/deactivate").status_code == 403
    assert admin.post(f"/admin/users/{target.user.id}/reactivate").json()["is_active"] is True


def test_admin_cannot_grant_platform_admin(eng: Engagement, privileged: Any, db: Session) -> None:
    admin = privileged(None, None, platform_admin=True)
    # There is no API to grant platform administration; extra fields are ignored.
    r = admin.post(
        f"/admin/users/{eng.client_user.user.id}/reactivate", json={"is_platform_admin": True}
    )
    assert r.status_code == 200 and r.json()["is_platform_admin"] is False
    r = eng.client_admin.patch(
        f"/organizations/{eng.client.id}/members/{eng.client_user.user.id}",
        json={"is_platform_admin": True},
    )
    user = db.get(User, eng.client_user.user.id)
    assert user is not None and user.is_platform_admin is False


def test_admin_organization_update_and_history(eng: Engagement, privileged: Any) -> None:
    admin = privileged(None, None, platform_admin=True)
    r = admin.patch(f"/admin/organizations/{eng.client.id}", json={"is_active": False})
    assert r.status_code == 200 and r.json()["is_active"] is False
    assert eng.client_user.get(f"/organizations/{eng.client.id}").status_code == 404
    events = admin.get("/admin/audit-events", params={"action": "organization."}).json()
    assert events[0]["action"] == "organization.deactivate"
    orgs = admin.get("/admin/organizations", params={"kind": "provider"}).json()
    assert all(o["kind"] == "provider" for o in orgs)


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------


def test_write_rate_limit_is_enforced_with_retry_after(
    eng: Engagement, monkeypatch: pytest.MonkeyPatch, db: Session
) -> None:
    monkeypatch.setattr(get_settings(), "rate_limit_write_per_minute", 3)
    aid = create_audit(eng)["id"]  # 1st write
    codes = [
        eng.lead.patch(f"/audits/{aid}", json={"title": f"Title {i}"}).status_code for i in range(3)
    ]
    assert codes == [200, 200, 429]
    r = eng.lead.patch(f"/audits/{aid}", json={"title": "Again"})
    assert r.status_code == 429 and r.headers["Retry-After"] == "60"
    assert r.json()["error"]["code"] == "rate_limit.exceeded"
    # Reads are not limited by the write budget; other users are unaffected.
    assert eng.lead.get(f"/audits/{aid}").status_code == 200
    assert make_asset(eng.client_admin, eng.client, name="Other user's write")["id"]
    ev = db.scalar(select(AuditEvent).where(AuditEvent.action == "rate_limit.exceeded"))
    assert ev is not None and ev.details["category"] == "write"


def test_download_upload_admin_and_recovery_limits(
    eng: Engagement, privileged: Any, monkeypatch: pytest.MonkeyPatch, client: Any
) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "rate_limit_admin_per_minute", 2)
    monkeypatch.setattr(s, "rate_limit_recovery_per_hour", 2)
    admin = privileged(None, None, platform_admin=True)
    codes = [admin.get("/admin/users").status_code for _ in range(3)]
    assert codes == [200, 200, 429]
    codes = [
        client.post("/api/v1/auth/password/forgot", json={"email": "a@b.example.com"}).status_code
        for _ in range(3)
    ]
    assert codes == [202, 202, 429]


def test_sensitive_limit_on_password_change(
    eng: Engagement, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "rate_limit_sensitive_per_minute", 2)
    body = {"current_password": "wrong", "new_password": "Another-Strong-Pass-77!"}
    codes = [eng.lead.post("/auth/password/change", json=body).status_code for _ in range(3)]
    assert codes == [400, 400, 429]


def test_default_limits_do_not_block_normal_use(eng: Engagement) -> None:
    s = get_settings()
    assert s.rate_limit_write_per_minute >= 60
    assert s.rate_limit_download_per_minute >= 60
    aid = create_audit(eng)["id"]
    for i in range(20):
        assert eng.lead.patch(f"/audits/{aid}", json={"title": f"Title {i:02d}"}).status_code == 200


def test_membership_model_defaults(db: Session, make_org: Any, make_user: Any) -> None:
    org = make_org(OrganizationKind.CLIENT)
    u = make_user(org, Role.CLIENT_USER)
    m = db.scalar(select(Membership).where(Membership.user_id == u.id))
    assert m is not None and m.is_active is True and m.deactivated_at is None
