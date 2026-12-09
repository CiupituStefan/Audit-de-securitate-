"""Access resolution for audit engagements and client asset inventories.

An audit involves two tenants: the *provider* organisation that performs it and the
*client* organisation that is audited. A user's rights on an audit come from their
membership role in either organisation:

* provider-only permissions (manage audit/scope/authorization, verify assets) are
  evaluated against the provider membership only;
* client-only permissions (approve scope/authorization) against the client
  membership only — so nobody can approve their own work from the provider side;
* platform administrators without a membership get read-only access.

Users with no relationship to either organisation get **404**, so the existence of
other tenants' audits is never revealed.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Literal

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Auth
from app.core.context import RequestContext
from app.core.errors import AppError, not_found
from app.core.rbac import (
    CLIENT_ONLY_PERMISSIONS,
    PROVIDER_ONLY_PERMISSIONS,
    OrganizationKind,
    Permission,
    Role,
    has_permission,
)
from app.models import Audit, Organization, ProviderClientLink
from app.services.audit import record_event

READ_ONLY_PERMISSIONS: frozenset[Permission] = frozenset(
    {Permission.AUDIT_READ, Permission.ASSET_READ}
)

Side = Literal["provider", "client", "platform"]


def active_role_in(auth: Auth, org_id: uuid.UUID) -> Role | None:
    for m in auth.user.memberships:
        if m.organization_id == org_id and m.organization.is_active:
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
        return _evaluate(
            permission,
            [self.provider_role] if self.provider_role else [],
            [self.client_role] if self.client_role else [],
            self.auth.user.is_platform_admin,
        )

    def require(self, permission: Permission, db: Session, ctx: RequestContext) -> None:
        if not self.can(permission):
            raise deny(
                db, ctx, self.auth, permission, self.acting_organization_id, audit_id=self.audit.id
            )


def load_audit_access(db: Session, auth: Auth, audit_id: uuid.UUID) -> AuditAccess:
    audit = db.get(Audit, audit_id)
    if audit is None:
        raise not_found()
    provider_role = active_role_in(auth, audit.provider_organization_id)
    client_role = active_role_in(auth, audit.client_organization_id)
    if provider_role is None and client_role is None and not auth.user.is_platform_admin:
        raise not_found()
    access = AuditAccess(auth, audit, provider_role, client_role)
    if not access.can(Permission.AUDIT_READ):
        raise not_found()
    return access


def linked_provider_ids(db: Session, client_org_id: uuid.UUID) -> list[uuid.UUID]:
    return list(
        db.scalars(
            select(ProviderClientLink.provider_organization_id).where(
                ProviderClientLink.client_organization_id == client_org_id
            )
        )
    )


def is_linked(db: Session, provider_id: uuid.UUID, client_id: uuid.UUID) -> bool:
    return (
        db.scalar(
            select(ProviderClientLink.id).where(
                ProviderClientLink.provider_organization_id == provider_id,
                ProviderClientLink.client_organization_id == client_id,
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
