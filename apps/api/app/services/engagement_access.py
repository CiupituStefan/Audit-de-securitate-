"""Access resolution for audit engagements and client asset inventories.

An audit involves two tenants: the *provider* organisation that performs it and the
*client* organisation that is audited. A user's rights on an audit come from their
membership role in either organisation:

* provider-only permissions (manage audit/scope/authorization, verify assets) are
  evaluated against the provider membership only;
* client-only permissions (approve scope/authorization) against the client
  membership only — so nobody can approve their own work from the provider side;
* platform administrators without a membership get read-only access;
* provider members with the organisation role ``auditor`` get engagement rights only
  through their role in the audit team (``TEAM_ROLE_PERMISSIONS``), and completing an
  audit (``audit:review``) requires the team role ``reviewer`` (never the lead).

Deactivated memberships and revoked provider/client links grant nothing (Sprint 03).

Users with no relationship to either organisation get **404**, so the existence of
other tenants' audits is never revealed.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import date
from typing import Literal

from fastapi import status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.deps import Auth
from app.core.audit_domain import TeamRole
from app.core.context import RequestContext
from app.core.errors import AppError, not_found
from app.core.operations import TeamMemberStatus
from app.core.rbac import (
    CLIENT_ONLY_PERMISSIONS,
    PROVIDER_ONLY_PERMISSIONS,
    TEAM_ROLE_PERMISSIONS,
    TEAM_SCOPED_ROLES,
    OrganizationKind,
    Permission,
    Role,
    has_permission,
)
from app.models import Audit, AuditTeamMember, Organization, ProviderClientLink
from app.services.audit import record_event

READ_ONLY_PERMISSIONS: frozenset[Permission] = frozenset(
    {Permission.AUDIT_READ, Permission.ASSET_READ}
)

Side = Literal["provider", "client", "platform"]


def active_role_in(auth: Auth, org_id: uuid.UUID) -> Role | None:
    for m in auth.user.memberships:
        if m.organization_id == org_id and m.is_active and m.organization.is_active:
            return m.role
    return None


def _evaluate(
    permission: Permission,
    provider_roles: list[Role],
    client_roles: list[Role],
    is_platform_admin: bool,
) -> bool:
    if permission not in CLIENT_ONLY_PERMISSIONS and any(
        has_permission(r, permission) for r in provider_roles
    ):
        return True
    if permission not in PROVIDER_ONLY_PERMISSIONS and any(
        has_permission(r, permission) for r in client_roles
    ):
        return True
    return is_platform_admin and permission in READ_ONLY_PERMISSIONS


def deny(
    db: Session,
    ctx: RequestContext,
    auth: Auth,
    permission: Permission,
    organization_id: uuid.UUID,
    **details: object,
) -> AppError:
    record_event(
        db,
        action="authz.denied",
        outcome="denied",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        organization_id=organization_id,
        details={"permission": permission.value, **{k: str(v) for k, v in details.items()}},
        commit=True,
    )
    return AppError("auth.forbidden", status.HTTP_403_FORBIDDEN)


@dataclass
class AuditAccess:
    auth: Auth
    audit: Audit
    provider_role: Role | None
    client_role: Role | None
    team_role: TeamRole | None = None
    # False once a platform administrator revoked the provider/client link: the audit
    # stays readable (history, evidence) but nothing can be changed any more.
    link_active: bool = True

    @property
    def side(self) -> Side:
        if self.provider_role is not None:
            return "provider"
        if self.client_role is not None:
            return "client"
        return "platform"

    @property
    def acting_organization_id(self) -> uuid.UUID:
        """Organisation under which this user's actions are logged."""
        if self.provider_role is None and self.client_role is not None:
            return self.audit.client_organization_id
        return self.audit.provider_organization_id

    def can(self, permission: Permission) -> bool:
        if not self.link_active and permission not in READ_ONLY_PERMISSIONS:
            return False
        if permission in (
            Permission.AUDIT_REVIEW,
            Permission.RISK_APPROVE,
            Permission.FINDING_CONTEST_DECIDE,
        ):
            # Independent review: only a reviewer of this team, never the lead auditor.
            return (
                self.provider_role is not None
                and self.team_role == TeamRole.REVIEWER
                and self.auth.user.id != self.audit.lead_auditor_id
            )
        provider_roles: list[Role] = []
        if self.provider_role is not None and self.provider_role not in TEAM_SCOPED_ROLES:
            provider_roles.append(self.provider_role)
        if _evaluate(
            permission,
            provider_roles,
            [self.client_role] if self.client_role else [],
            self.auth.user.is_platform_admin,
        ):
            return True
        if self.provider_role in TEAM_SCOPED_ROLES:
            assert self.provider_role is not None
            # Organisation-level rights of the role (read, asset work) still apply...
            if permission not in TEAM_GATED and has_permission(self.provider_role, permission):
                return permission not in CLIENT_ONLY_PERMISSIONS
            # ...engagement rights come from the team role only.
            if self.team_role is not None and permission in TEAM_ROLE_PERMISSIONS[self.team_role]:
                return True
        return False

    def require(self, permission: Permission, db: Session, ctx: RequestContext) -> None:
        if not self.can(permission):
            raise deny(
                db, ctx, self.auth, permission, self.acting_organization_id, audit_id=self.audit.id
            )


# Permissions that, for team-scoped organisation roles, come only from the team role.
TEAM_GATED: frozenset[Permission] = frozenset(
    {
        Permission.AUDIT_MANAGE,
        Permission.SCOPE_MANAGE,
        Permission.AUTHORIZATION_MANAGE,
        Permission.TEAM_MANAGE,
        Permission.AUDIT_REVIEW,
        Permission.TECHNICAL_EXECUTE,
        Permission.FINDING_REVIEW,
        Permission.TECHNICAL_STOP,
        Permission.REPORT_MANAGE,
        Permission.COMPLIANCE_ASSESS,
        Permission.TASK_MANAGE,
        Permission.TASK_WORK,
        Permission.CALENDAR_MANAGE,
        Permission.REQUEST_MANAGE,
        Permission.MESSAGE_POST,
        Permission.QUESTIONNAIRE_MANAGE,
        Permission.RISK_MANAGE,
        Permission.RISK_APPROVE,
        Permission.DOCUMENT_REVIEW,
        Permission.FINDING_CONTEST_RESPOND,
        Permission.FINDING_CONTEST_DECIDE,
    }
)


def team_role_of(db: Session, audit_id: uuid.UUID, user_id: uuid.UUID) -> TeamRole | None:
    """The member's team role, only while the assignment is in force (Sprint 07): an
    active status and, when set, today within ``starts_on``..``ends_on``. A suspended or
    withdrawn member, or one outside the assignment period, has no team rights."""
    today = date.today()
    return db.scalar(
        select(AuditTeamMember.role).where(
            AuditTeamMember.audit_id == audit_id,
            AuditTeamMember.user_id == user_id,
            AuditTeamMember.status == TeamMemberStatus.ACTIVE,
            or_(AuditTeamMember.starts_on.is_(None), AuditTeamMember.starts_on <= today),
            or_(AuditTeamMember.ends_on.is_(None), AuditTeamMember.ends_on >= today),
        )
    )


def load_audit_access(db: Session, auth: Auth, audit_id: uuid.UUID) -> AuditAccess:
    audit = db.get(Audit, audit_id)
    if audit is None:
        raise not_found()
    provider_role = active_role_in(auth, audit.provider_organization_id)
    client_role = active_role_in(auth, audit.client_organization_id)
    if provider_role is None and client_role is None and not auth.user.is_platform_admin:
        raise not_found()
    team_role = team_role_of(db, audit.id, auth.user.id) if provider_role is not None else None
    link_active = is_linked(db, audit.provider_organization_id, audit.client_organization_id)
    access = AuditAccess(auth, audit, provider_role, client_role, team_role, link_active)
    if not access.can(Permission.AUDIT_READ):
        raise not_found()
    return access


def linked_provider_ids(db: Session, client_org_id: uuid.UUID) -> list[uuid.UUID]:
    return list(
        db.scalars(
            select(ProviderClientLink.provider_organization_id).where(
                ProviderClientLink.client_organization_id == client_org_id,
                ProviderClientLink.revoked_at.is_(None),
            )
        )
    )


def is_linked(db: Session, provider_id: uuid.UUID, client_id: uuid.UUID) -> bool:
    return (
        db.scalar(
            select(ProviderClientLink.id).where(
                ProviderClientLink.provider_organization_id == provider_id,
                ProviderClientLink.client_organization_id == client_id,
                ProviderClientLink.revoked_at.is_(None),
            )
        )
        is not None
    )


@dataclass
class InventoryAccess:
    """Access to a client organisation's asset inventory."""

    auth: Auth
    organization: Organization
    own_role: Role | None
    provider_roles: list[Role] = field(default_factory=list)

    def can(self, permission: Permission) -> bool:
        return _evaluate(
            permission,
            self.provider_roles,
            [self.own_role] if self.own_role else [],
            self.auth.user.is_platform_admin,
        )

    def acts_as_client(self, permission: Permission) -> bool:
        """True when the client-side membership itself grants ``permission``."""
        return self.own_role is not None and has_permission(self.own_role, permission)

    def require(self, permission: Permission, db: Session, ctx: RequestContext) -> None:
        if not self.can(permission):
            raise deny(db, ctx, self.auth, permission, self.organization.id)


def load_inventory_access(db: Session, auth: Auth, org_id: uuid.UUID) -> InventoryAccess:
    org = db.get(Organization, org_id)
    if org is None or org.kind != OrganizationKind.CLIENT or not org.is_active:
        raise not_found()
    own_role = active_role_in(auth, org_id)
    provider_roles = [
        role
        for pid in linked_provider_ids(db, org_id)
        if (role := active_role_in(auth, pid)) is not None
    ]
    if own_role is None and not provider_roles and not auth.user.is_platform_admin:
        raise not_found()
    access = InventoryAccess(auth, org, own_role, provider_roles)
    if not access.can(Permission.ASSET_READ):
        raise not_found()
    return access
