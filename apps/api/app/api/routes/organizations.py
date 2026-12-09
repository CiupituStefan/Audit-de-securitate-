"""Organisations (tenants), memberships, tenant audit log and dashboard summary."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import ColumnElement, and_, func, or_, select
from sqlalchemy.exc import IntegrityError

from app.api.deps import (
    DB,
    Ctx,
    CurrentAuth,
    PlatformAdmin,
    Tenant,
    TenantContext,
    require_permission,
)
from app.core.errors import AppError
from app.core.rbac import PRIVILEGED_ROLES, ROLES_BY_KIND, OrganizationKind, Permission, Role
from app.core.security import hash_password
from app.db.base import utcnow
from app.models import AuditEvent, Membership, Organization, ProviderClientLink, User
from app.schemas.audits import ClientLinkCreate, OrgRef
from app.schemas.organizations import (
    AuditEventOut,
    DashboardSummary,
    MemberCreate,
    MemberOut,
    OrganizationCreate,
    OrganizationOut,
)
from app.services.audit import record_event
from app.services.users import get_user_by_email, normalize_email

router = APIRouter(prefix="/organizations", tags=["organizations"])


OrgRead = Annotated[TenantContext, Depends(require_permission(Permission.ORG_READ))]
MembersRead = Annotated[TenantContext, Depends(require_permission(Permission.MEMBERS_READ))]
MembersManage = Annotated[TenantContext, Depends(require_permission(Permission.MEMBERS_MANAGE))]
AuditLogRead = Annotated[TenantContext, Depends(require_permission(Permission.AUDIT_LOG_READ))]
AuditRead = Annotated[TenantContext, Depends(require_permission(Permission.AUDIT_READ))]


def tenant_events_filter(org_id: object) -> ColumnElement[bool]:
    """Events visible in a tenant's security log.

    * events recorded against the organisation itself, and
    * account-level authentication events (``organization_id IS NULL``, ``auth.*``)
      of the organisation's current members.

    Org-scoped events of *other* tenants are never included, even for shared users.
    """
    member_ids = select(Membership.user_id).where(Membership.organization_id == org_id)
    return or_(
        AuditEvent.organization_id == org_id,
        and_(
            AuditEvent.organization_id.is_(None),
            AuditEvent.action.like("auth.%"),
            AuditEvent.actor_user_id.in_(member_ids),
        ),
    )


@router.get("", response_model=list[OrganizationOut])
def list_organizations(auth: CurrentAuth, db: DB) -> list[Organization]:
    if auth.user.is_platform_admin:
        return list(db.scalars(select(Organization).order_by(Organization.name)))
    return sorted(
        (m.organization for m in auth.user.memberships if m.organization.is_active),
        key=lambda o: o.name,
    )


@router.post("", response_model=OrganizationOut, status_code=status.HTTP_201_CREATED)
def create_organization(
    body: OrganizationCreate, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> Organization:
    org = Organization(**body.model_dump())
    db.add(org)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise AppError("resource.conflict", status.HTTP_409_CONFLICT) from exc
    record_event(
        db,
        action="organization.create",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        organization_id=org.id,
        target_type="organization",
        target_id=org.id,
        details={"kind": org.kind.value, "slug": org.slug},
    )
    db.commit()
    return org


@router.get("/{org_id}", response_model=OrganizationOut)
def get_organization(tenant: Tenant) -> Organization:
    return tenant.organization


@router.get("/{org_id}/members", response_model=list[MemberOut])
def list_members(tenant: MembersRead, db: DB) -> list[MemberOut]:
    rows = db.execute(
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.organization_id == tenant.organization.id)
        .order_by(User.full_name)
    ).all()
    return [
        MemberOut(
            user_id=u.id,
            email=u.email,
            full_name=u.full_name,
            role=m.role,
            mfa_enabled=u.mfa_enabled,
            is_active=u.is_active,
            joined_at=m.created_at,
        )
        for m, u in rows
    ]


@router.post("/{org_id}/members", response_model=MemberOut, status_code=status.HTTP_201_CREATED)
def add_member(body: MemberCreate, tenant: MembersManage, db: DB, ctx: Ctx) -> MemberOut:
    org: Organization = tenant.organization
    if body.role not in ROLES_BY_KIND[org.kind]:
        raise AppError("validation.invalid_choice", status.HTTP_422_UNPROCESSABLE_CONTENT)
    # Only org admins / platform admins may grant org_admin.
    if body.role == Role.ORG_ADMIN and not (
        tenant.auth.user.is_platform_admin or tenant.role == Role.ORG_ADMIN
    ):
        raise AppError("auth.forbidden", status.HTTP_403_FORBIDDEN)

    email = normalize_email(str(body.email))
    user = get_user_by_email(db, email)
    if user is None:
        user = User(
            email=email,
            full_name=body.full_name,
            locale=body.locale,
            password_hash=hash_password(body.initial_password),
        )
        db.add(user)
        db.flush()
    elif any(m.organization_id == org.id for m in user.memberships):
        raise AppError("resource.conflict", status.HTTP_409_CONFLICT)
    membership = Membership(user_id=user.id, organization_id=org.id, role=body.role)
    db.add(membership)
    db.flush()
    record_event(
        db,
        action="membership.create",
        outcome="success",
        ctx=ctx,
        actor_user_id=tenant.auth.user.id,
        actor_email=tenant.auth.user.email,
        organization_id=org.id,
        target_type="user",
        target_id=user.id,
        details={"role": body.role.value},
    )
    db.commit()
    return MemberOut(
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=membership.role,
        mfa_enabled=user.mfa_enabled,
        is_active=user.is_active,
        joined_at=membership.created_at,
    )


@router.get("/{org_id}/audit-events", response_model=list[AuditEventOut])
def list_audit_events(
    tenant: AuditLogRead,
    db: DB,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    before_id: Annotated[int | None, Query(ge=1)] = None,
) -> list[AuditEvent]:
    stmt = select(AuditEvent).where(tenant_events_filter(tenant.organization.id))
    if before_id:
        stmt = stmt.where(AuditEvent.id < before_id)
    return list(db.scalars(stmt.order_by(AuditEvent.id.desc()).limit(limit)))


@router.get("/{org_id}/dashboard", response_model=DashboardSummary)
def dashboard(tenant: OrgRead, db: DB) -> DashboardSummary:
    """Real, stored figures only — no placeholder metrics."""
    org_id = tenant.organization.id
    since = utcnow() - timedelta(hours=24)
    members = db.execute(
        select(Membership.role, User.mfa_enabled)
        .join(User, User.id == Membership.user_id)
        .where(Membership.organization_id == org_id, User.is_active.is_(True))
    ).all()
    member_ids = select(Membership.user_id).where(Membership.organization_id == org_id)
    events_24h = (
        db.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(tenant_events_filter(org_id), AuditEvent.occurred_at >= since)
        )
        or 0
    )
    failed_24h = (
        db.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(
                AuditEvent.action == "auth.login",
                AuditEvent.outcome == "failure",
                AuditEvent.occurred_at >= since,
                AuditEvent.actor_user_id.in_(member_ids),
            )
        )
        or 0
    )
    return DashboardSummary(
        organization=OrganizationOut.model_validate(tenant.organization),
        role=tenant.role,
        member_count=len(members),
        members_without_mfa=sum(
            1 for role, enabled in members if not enabled and role in PRIVILEGED_ROLES
        ),
        security_events_24h=events_24h,
        failed_logins_24h=failed_24h,
    )


# ---------------------------------------------------------------------------
# Provider ↔ client engagement links (Sprint 02)
# ---------------------------------------------------------------------------


@router.get("/{org_id}/clients", response_model=list[OrgRef])
def list_linked_clients(tenant: AuditRead, db: DB) -> list[Organization]:
    """Client organisations this provider is engaged by (empty for client orgs)."""
    return list(
        db.scalars(
            select(Organization)
            .join(
                ProviderClientLink,
                ProviderClientLink.client_organization_id == Organization.id,
            )
            .where(
                ProviderClientLink.provider_organization_id == tenant.organization.id,
                Organization.is_active.is_(True),
            )
            .order_by(Organization.name)
        )
    )


@router.post("/{org_id}/clients", response_model=OrgRef, status_code=status.HTTP_201_CREATED)
def link_client(
    org_id: uuid.UUID, body: ClientLinkCreate, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> Organization:
    provider = db.get(Organization, org_id)
    client = db.get(Organization, body.client_organization_id)
    if provider is None or client is None:
        raise AppError("resource.not_found", status.HTTP_404_NOT_FOUND)
    if provider.kind != OrganizationKind.PROVIDER or client.kind != OrganizationKind.CLIENT:
        raise AppError("organization.link_kinds_invalid", status.HTTP_422_UNPROCESSABLE_CONTENT)
    db.add(
        ProviderClientLink(
            provider_organization_id=provider.id,
            client_organization_id=client.id,
            created_by_user_id=auth.user.id,
        )
    )
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise AppError("resource.conflict", status.HTTP_409_CONFLICT) from exc
    record_event(
        db,
        action="organization.client_link",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        organization_id=provider.id,
        target_type="organization",
        target_id=client.id,
    )
    db.commit()
    return client
