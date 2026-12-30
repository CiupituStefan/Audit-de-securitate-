"""Organisations (tenants), memberships, invitations, tenant audit log and dashboard.

Sprint 03: members can be invited (single-use link to set a password), have their role
changed and be deactivated/reactivated. Nobody changes their own membership, only an
org_admin (or a platform admin) grants or alters ``org_admin``, and the last active
org_admin of an organisation cannot be removed.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.api import log_files
from app.api.deps import (
    DB,
    Ctx,
    CurrentAuth,
    PlatformAdmin,
    Tenant,
    TenantContext,
    require_permission,
)
from app.api.listing import cap
from app.api.log_filters import LogFilters
from app.api.ratelimit import AdminLimit, DownloadLimit, WriteLimit
from app.core.audit_domain import TokenPurpose
from app.core.config import get_settings
from app.core.errors import AppError, not_found
from app.core.rbac import ROLES_BY_KIND, OrganizationKind, Permission, Role
from app.core.security import hash_password, new_token
from app.core.security_log import ABOUT_ORGANIZATION, KINDS, OWN_CLIENT, OWN_FIRM, LogCategory
from app.db.base import utcnow
from app.models import AuditEvent, Membership, Organization, ProviderClientLink, User
from app.schemas.audits import ClientLinkCreate, OrgRef
from app.schemas.organizations import (
    DashboardSummary,
    InvitationCreate,
    MemberCreate,
    MemberOut,
    MemberUpdate,
    OrganizationCreate,
    OrganizationOut,
)
from app.schemas.people import (
    DepartureOut,
    HandedOverOut,
    LeaveIn,
    OpenWorkOut,
    WorkItemOut,
    WorkKindOut,
)
from app.schemas.security_log import (
    AuditEventOut,
    LogAuditOut,
    LogFileIn,
    LogFiltersOut,
    LogPersonOut,
)
from app.services import account_tokens, administrators
from app.services import audits as audit_svc
from app.services.audit import record_event
from app.services.people import leaving as leaving_svc
from app.services.people import open_work, terms
from app.services.security_log import reading
from app.services.users import get_user_by_email, lock_user, normalize_email

router = APIRouter(prefix="/organizations", tags=["organizations"], dependencies=[WriteLimit])


OrgRead = Annotated[TenantContext, Depends(require_permission(Permission.ORG_READ))]
MembersRead = Annotated[TenantContext, Depends(require_permission(Permission.MEMBERS_READ))]
MembersManage = Annotated[TenantContext, Depends(require_permission(Permission.MEMBERS_MANAGE))]
AuditLogRead = Annotated[TenantContext, Depends(require_permission(Permission.AUDIT_LOG_READ))]
AuditRead = Annotated[TenantContext, Depends(require_permission(Permission.AUDIT_READ))]


@router.get("", response_model=list[OrganizationOut])
def list_organizations(auth: CurrentAuth, db: DB) -> list[Organization]:
    if auth.user.is_platform_admin:
        return list(db.scalars(select(Organization).order_by(Organization.name)))
    return sorted(
        (m.organization for m in auth.memberships if m.is_active and m.organization.is_active),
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
        .where(Membership.organization_id == tenant.organization.id, User.removed_at.is_(None))
        .order_by(User.full_name)
    ).all()
    pending = account_tokens.pending_invitation_user_ids(db, [u.id for _, u in rows])
    return [_member_out(m, u, u.id in pending) for m, u in rows]


def _member_out(m: Membership, u: User, invitation_pending: bool = False) -> MemberOut:
    return MemberOut(
        user_id=u.id,
        email=u.email,
        full_name=u.full_name,
        role=m.role,
        mfa_enabled=u.mfa_enabled,
        is_active=u.is_active,
        joined_at=m.created_at,
        membership_active=m.is_active,
        invitation_pending=invitation_pending,
    )


def _check_role_grant(tenant: TenantContext, role: Role) -> None:
    """Allowed roles for the org kind; only org/platform admins grant org_admin."""
    if role not in ROLES_BY_KIND[tenant.organization.kind]:
        raise AppError("validation.invalid_choice", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if role == Role.ORG_ADMIN and not (
        tenant.auth.user.is_platform_admin or tenant.role == Role.ORG_ADMIN
    ):
        raise AppError("auth.forbidden", status.HTTP_403_FORBIDDEN)


def _refuse_platform_admin(db: DB, user: User) -> None:
    """A platform administrator is not also one of an organisation's people (Sprint 21).
    Held, so that the right is not accepted at this very moment. The answer does not say
    why: it is not for the organisation to know."""
    if lock_user(db, user.id).is_platform_admin:
        raise AppError("invitation.account_unavailable", status.HTTP_409_CONFLICT)


@router.post(
    "/{org_id}/members",
    response_model=MemberOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[AdminLimit],
)
def add_member(body: MemberCreate, tenant: MembersManage, db: DB, ctx: Ctx) -> MemberOut:
    org: Organization = tenant.organization
    _check_role_grant(tenant, body.role)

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
    _refuse_platform_admin(db, user)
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


def _locked_member(
    db: DB, tenant: TenantContext, ctx: Ctx, user_id: uuid.UUID
) -> tuple[Membership, User]:
    """Somebody else's membership, held until the change is done."""
    org = tenant.organization
    if user_id == tenant.auth.user.id:
        record_event(
            db,
            action="membership.update",
            outcome="denied",
            ctx=ctx,
            actor_user_id=tenant.auth.user.id,
            actor_email=tenant.auth.user.email,
            organization_id=org.id,
            target_type="user",
            target_id=user_id,
            details={"error": "self_change"},
            commit=True,
        )
        raise AppError("membership.self_change", status.HTTP_403_FORBIDDEN)
    administrators.lock(db, org.id)  # before counting: two changes wait for each other
    row = db.execute(
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.organization_id == org.id, Membership.user_id == user_id)
        .with_for_update(of=Membership)
    ).first()
    if row is None:
        raise not_found()
    membership, user = row
    if user.removed_at is not None:
        raise not_found()
    # Changing an org_admin's membership is reserved to org/platform admins.
    if membership.role == Role.ORG_ADMIN:
        _check_role_grant(tenant, Role.ORG_ADMIN)
    return membership, user


def _ends_last_admin(
    db: DB,
    tenant: TenantContext,
    membership: Membership,
    user: User,
    *,
    leaving: bool,
    new_role: Role,
    reason: str | None,
) -> str | None:
    """The reason to record when this takes the last administrator away; refused without."""
    org = tenant.organization
    last_admin = (
        user.is_active
        and membership.is_active
        and membership.role in administrators.ADMIN_ROLES
        and (leaving or new_role not in administrators.ADMIN_ROLES)
        and bool(administrators.without_admin(db, [org.id], except_user=user.id))
    )
    if (
        not last_admin
        and membership.role == Role.ORG_ADMIN
        and membership.is_active
        and (leaving or new_role != Role.ORG_ADMIN)
    ):
        admins = db.scalar(
            select(func.count())
            .select_from(Membership)
            .where(
                Membership.organization_id == org.id,
                Membership.role == Role.ORG_ADMIN,
                Membership.is_active.is_(True),
            )
        )
        last_admin = (admins or 0) <= 1
    if not last_admin:
        return None
    return administrators.emergency(
        reason,
        platform_admin=tenant.auth.user.is_platform_admin,
        code="membership.last_admin",
    )


def _end(membership: Membership, actor: User) -> None:
    membership.is_active = False
    membership.deactivated_at = utcnow()
    membership.deactivated_by_user_id = actor.id


@router.patch("/{org_id}/members/{user_id}", response_model=MemberOut, dependencies=[AdminLimit])
def update_member(
    user_id: uuid.UUID, body: MemberUpdate, tenant: MembersManage, db: DB, ctx: Ctx
) -> MemberOut:
    org = tenant.organization
    membership, user = _locked_member(db, tenant, ctx, user_id)
    changes: dict[str, dict[str, object]] = {}
    if body.role is not None and body.role != membership.role:
        _check_role_grant(tenant, body.role)
        changes["role"] = {"from": membership.role.value, "to": body.role.value}
    if body.is_active is not None and body.is_active != membership.is_active:
        changes["is_active"] = {"from": membership.is_active, "to": body.is_active}
    if not changes:
        return _member_out(membership, user)
    leaving = membership.is_active and body.is_active is False
    new_role = body.role or membership.role
    reason = _ends_last_admin(
        db, tenant, membership, user, leaving=leaving, new_role=new_role, reason=body.reason
    )
    if "role" in changes and body.role is not None:
        membership.role = body.role
    if "is_active" in changes and body.is_active is not None:
        if body.is_active:
            _refuse_platform_admin(db, user)
            membership.is_active = True
            membership.deactivated_at = membership.deactivated_by_user_id = None
        else:
            _end(membership, tenant.auth.user)
    action = "membership.update"
    if list(changes) == ["is_active"]:
        action = "membership.reactivate" if membership.is_active else "membership.deactivate"
    record_event(
        db,
        action=action,
        outcome="success",
        ctx=ctx,
        actor_user_id=tenant.auth.user.id,
        actor_email=tenant.auth.user.email,
        organization_id=org.id,
        target_type="user",
        target_id=user.id,
        details={"changes": changes, **({"last_admin": True, "reason": reason} if reason else {})},
    )
    if leaving:
        db.flush()
        leaving_svc.tell_open(db, org, user.id, tenant.auth.user.id, utcnow().date().isoformat())
    db.commit()
    return _member_out(membership, user)


# ---------------------------------------------------------------------------
# Leaving, with the open work handed over (Sprint 19)
# ---------------------------------------------------------------------------

SHOWN_ITEMS = 50


@router.get("/{org_id}/members/{user_id}/open-work", response_model=OpenWorkOut)
def member_open_work(user_id: uuid.UUID, tenant: MembersManage, db: DB) -> OpenWorkOut:
    """What is open in this member's name, before they leave; also after, for whoever
    left without handing it over."""
    org = tenant.organization
    known = db.scalar(
        select(Membership.id)
        .join(User, User.id == Membership.user_id)
        .where(
            Membership.organization_id == org.id,
            Membership.user_id == user_id,
            User.removed_at.is_(None),
        )
    )
    if known is None:
        raise not_found()
    work = open_work.of(db, org, user_id)
    return OpenWorkOut(
        total=sum(len(items) for items in work.values()),
        kinds=[
            WorkKindOut(
                kind=kind,
                count=len(items),
                items=[
                    WorkItemOut.model_validate(i, from_attributes=True) for i in items[:SHOWN_ITEMS]
                ],
            )
            for kind, items in work.items()
        ],
        last_admin=any(o.id == org.id for o in administrators.last_in(db, user_id)),
    )


@router.post(
    "/{org_id}/members/{user_id}/leave",
    response_model=DepartureOut,
    dependencies=[AdminLimit],
)
def leave(
    user_id: uuid.UUID, body: LeaveIn, tenant: MembersManage, db: DB, ctx: Ctx
) -> DepartureOut:
    """Access ends and the open work goes to the successors, in one transaction."""
    org = tenant.organization
    membership, user = _locked_member(db, tenant, ctx, user_id)
    leaving_svc.check_successors(db, org, user_id, body.successors)
    was_active = membership.is_active
    reason = _ends_last_admin(
        db,
        tenant,
        membership,
        user,
        leaving=was_active,
        new_role=membership.role,
        reason=body.reason,
    )
    if was_active:
        _end(membership, tenant.auth.user)
        db.flush()
    departure = leaving_svc.hand_over(db, org, user.id, tenant.auth.user.id, body.successors)
    record_event(
        db,
        action="membership.leave",
        outcome="success",
        ctx=ctx,
        actor_user_id=tenant.auth.user.id,
        actor_email=tenant.auth.user.email,
        organization_id=org.id,
        target_type="user",
        target_id=user.id,
        details={
            "departure_id": str(departure.id),
            "was_active": was_active,
            "handed_over": departure.items,
            **({"last_admin": True, "reason": reason} if reason else {}),
        },
    )
    db.commit()
    refs = audit_svc.user_refs(
        db, [uuid.UUID(i["successor_id"]) for i in departure.items if i["successor_id"]]
    )
    return DepartureOut(
        items=[
            HandedOverOut(
                kind=i["kind"],
                count=i["count"],
                given=i["given"],
                successor=refs.get(uuid.UUID(i["successor_id"])) if i["successor_id"] else None,
            )
            for i in departure.items
        ]
    )


@router.delete(
    "/{org_id}/invitations/{user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[AdminLimit],
)
def cancel_invitation(user_id: uuid.UUID, tenant: MembersManage, db: DB, ctx: Ctx) -> None:
    """An invitation nobody accepted is taken back. An account made only for it goes too;
    the answer is the same when the account stays because it is needed elsewhere."""
    membership, _user = _locked_member(db, tenant, ctx, user_id)
    role = membership.role.value
    terms.cancel_invitation(db, tenant.organization.id, user_id)
    record_event(
        db,
        action="invitation.cancel",
        outcome="success",
        ctx=ctx,
        actor_user_id=tenant.auth.user.id,
        actor_email=tenant.auth.user.email,
        organization_id=tenant.organization.id,
        target_type="user",
        target_id=user_id,
        # Not whether the account stayed: this log is the organisation's own.
        details={"role": role},
    )
    db.commit()


@router.post(
    "/{org_id}/invitations",
    response_model=MemberOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[AdminLimit],
)
def invite_member(body: InvitationCreate, tenant: MembersManage, db: DB, ctx: Ctx) -> MemberOut:
    """Invite someone by email. New accounts get a single-use link (72 h) to choose a
    password; existing accounts are simply added and informed."""
    org = tenant.organization
    _check_role_grant(tenant, body.role)
    email = normalize_email(str(body.email))
    user = get_user_by_email(db, email)
    token: str | None = None
    if user is None:
        # No usable password until the invitation is accepted.
        user = User(
            email=email,
            full_name=body.full_name,
            locale=body.locale,
            password_hash=hash_password(new_token()),
        )
        db.add(user)
        db.flush()
        token = account_tokens.issue(
            db,
            user,
            TokenPurpose.INVITATION,
            organization_id=org.id,
            created_by=tenant.auth.user.id,
        )
    elif not user.is_active:
        raise AppError("invitation.account_disabled", status.HTTP_409_CONFLICT)
    elif any(m.organization_id == org.id for m in user.memberships):
        raise AppError("resource.conflict", status.HTTP_409_CONFLICT)
    _refuse_platform_admin(db, user)
    membership = Membership(user_id=user.id, organization_id=org.id, role=body.role)
    db.add(membership)
    db.flush()
    record_event(
        db,
        action="invitation.create",
        outcome="success",
        ctx=ctx,
        actor_user_id=tenant.auth.user.id,
        actor_email=tenant.auth.user.email,
        organization_id=org.id,
        target_type="user",
        target_id=user.id,
        details={"role": body.role.value, "new_account": token is not None},
    )
    db.commit()
    account_tokens.send_invitation(user, org.name, token)
    return _member_out(membership, user, token is not None)


@router.get("/{org_id}/audit-events", response_model=list[AuditEventOut])
def list_audit_events(
    tenant: AuditLogRead,
    db: DB,
    filters: LogFilters,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[AuditEventOut]:
    """The organisation's security log, newest first: what was recorded for it, and what
    others did that is about it (Sprint 20)."""
    return reading.page(db, tenant.organization, filters, cap(limit))


@router.get("/{org_id}/audit-events/filters", response_model=LogFiltersOut)
def audit_event_filters(tenant: AuditLogRead, db: DB) -> LogFiltersOut:
    org = tenant.organization
    shown = OWN_CLIENT if org.kind == OrganizationKind.CLIENT else OWN_FIRM
    used = {KINDS[a].category for a in shown | ABOUT_ORGANIZATION}
    return LogFiltersOut(
        people=[
            LogPersonOut(id=i, full_name=name, organization=firm)
            for i, name, firm in reading.people(db, org)
        ],
        audits=[
            LogAuditOut(id=a.id, reference=a.reference, title=a.title)
            for a in reading.audits(db, org)
        ],
        categories=[c for c in LogCategory if c in used],
        complete_since=reading.state(db).since,
        file_max_days=get_settings().security_log_file_max_days,
    )


@router.post("/{org_id}/audit-events/file", dependencies=[DownloadLimit])
def audit_event_file(body: LogFileIn, tenant: AuditLogRead, db: DB, ctx: Ctx) -> StreamingResponse:
    """The same events as a file. The person proves again who they are."""
    return log_files.answer(db, tenant.auth, ctx, body, tenant.organization)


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
    recent = reading.Filters(since=since)
    events_24h = reading.count(db, reading.of_organization(db, tenant.organization, recent))
    failed_24h = reading.count(
        db,
        [
            q.where(AuditEvent.action == "auth.login", AuditEvent.outcome == "failure")
            for q in reading.of_organization(db, tenant.organization, recent)
        ],
    )
    return DashboardSummary(
        organization=OrganizationOut.model_validate(tenant.organization),
        role=tenant.role,
        member_count=len(members),
        # Every member must enrol MFA at the first sign-in (R34): count them all.
        members_without_mfa=sum(1 for _role, enabled in members if not enabled),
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
                ProviderClientLink.revoked_at.is_(None),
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
    existing = db.scalar(
        select(ProviderClientLink).where(
            ProviderClientLink.provider_organization_id == provider.id,
            ProviderClientLink.client_organization_id == client.id,
            ProviderClientLink.revoked_at.is_not(None),
        )
    )
    if existing is not None:
        existing.revoked_at = None
        existing.revoked_by_user_id = None
        existing.revocation_reason = None
        record_event(
            db,
            action="organization.client_link_reactivate",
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
