"""Platform administration (Sprint 03).

Only platform administrators (``users.is_platform_admin``) reach these endpoints; the
check is server-side (``PlatformAdmin``) and every change is written to the audit log.
Platform administrator status itself is given in ``routes/platform_admins.py`` (Sprint 21),
never by one person alone, so nobody can raise their own privileges here.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import asdict
from typing import Annotated

from fastapi import APIRouter, Query, status
from fastapi.responses import StreamingResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import selectinload

from app.api import log_files
from app.api.deps import DB, Ctx, PlatformAdmin
from app.api.log_filters import LogFilters
from app.api.ratelimit import AdminLimit, DownloadLimit, MfaResetLimit
from app.core.audit_domain import AuthorizationStatus, NotificationKind
from app.core.errors import AppError, not_found
from app.core.rbac import OrganizationKind, Permission
from app.db.base import utcnow
from app.models import (
    Audit,
    AuditAuthorization,
    Membership,
    MfaRecoveryCode,
    Organization,
    ProviderClientLink,
    User,
)
from app.schemas.admin import (
    AdminMembershipOut,
    AdminOrganizationOut,
    AdminUserOut,
    LinkCreate,
    LinkOut,
    LinkRevoke,
    MfaResetRequest,
    OrganizationImpactOut,
    StoredFilesOut,
    UserDeactivate,
    UserImpactOut,
)
from app.schemas.data_export import EndingExportOut, EndingOut, EndingPlanIn, EndingPlanOut
from app.schemas.organizations import OrganizationUpdate
from app.schemas.security_log import AuditEventOut, LogFileIn
from app.services import (
    administrators,
    email_change,
    notifications,
    offboarding,
    platform_admins,
    user_keys,
)
from app.services import audits as audit_svc
from app.services.audit import record_event
from app.services.security_log import reading
from app.services.sessions import revoke_all_sessions
from app.services.stored_files import checks
from app.services.users import lock_user

logger = logging.getLogger("cyberaudit.admin")

router = APIRouter(prefix="/admin", tags=["platform administration"], dependencies=[AdminLimit])


def _log(
    db: DB,
    auth: PlatformAdmin,
    ctx: Ctx,
    action: str,
    *,
    organization_id: uuid.UUID | None = None,
    target_type: str | None = None,
    target_id: uuid.UUID | None = None,
    details: dict[str, object] | None = None,
) -> None:
    record_event(
        db,
        action=action,
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        organization_id=organization_id,
        target_type=target_type,
        target_id=target_id,
        details=details or {},
    )


# ---------------------------------------------------------------------------
# Organisations
# ---------------------------------------------------------------------------


def _org_out(db: DB, orgs: list[Organization]) -> list[AdminOrganizationOut]:
    ids = [o.id for o in orgs]
    members = dict(
        db.execute(
            select(Membership.organization_id, func.count())
            .where(Membership.organization_id.in_(ids), Membership.is_active.is_(True))
            .group_by(Membership.organization_id)
        ).all()
    )
    links: dict[uuid.UUID, int] = {}
    for p, c in db.execute(
        select(
            ProviderClientLink.provider_organization_id, ProviderClientLink.client_organization_id
        ).where(ProviderClientLink.revoked_at.is_(None))
    ).all():
        links[p] = links.get(p, 0) + 1
        links[c] = links.get(c, 0) + 1
    alone = administrators.without_admin(db, ids)
    return [
        AdminOrganizationOut(
            id=o.id,
            name=o.name,
            slug=o.slug,
            kind=o.kind,
            country_code=o.country_code,
            is_active=o.is_active,
            created_at=o.created_at,
            member_count=members.get(o.id, 0),
            active_link_count=links.get(o.id, 0),
            without_admin=o.is_active and o.id in alone,
        )
        for o in orgs
    ]


@router.get("/organizations", response_model=list[AdminOrganizationOut])
def list_organizations(
    auth: PlatformAdmin,
    db: DB,
    kind: OrganizationKind | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
) -> list[AdminOrganizationOut]:
    stmt = select(Organization)
    if kind is not None:
        stmt = stmt.where(Organization.kind == kind)
    if q and q.strip():
        pattern = f"%{q.strip().replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(
            or_(
                Organization.name.ilike(pattern, escape="\\"),
                Organization.slug.ilike(pattern, escape="\\"),
            )
        )
    return _org_out(db, list(db.scalars(stmt.order_by(Organization.name))))


@router.patch("/organizations/{org_id}", response_model=AdminOrganizationOut)
def update_organization(
    org_id: uuid.UUID, body: OrganizationUpdate, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> AdminOrganizationOut:
    org = db.get(Organization, org_id)
    if org is None:
        raise not_found()
    changes: dict[str, dict[str, object]] = {}
    for key, value in body.model_dump(exclude_unset=True).items():
        if value is None:
            raise AppError("validation.field_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
        if getattr(org, key) != value:
            changes[key] = {"from": getattr(org, key), "to": value}
            setattr(org, key, value)
    if changes:
        action = "organization.update"
        if "is_active" in changes:
            action = "organization.activate" if org.is_active else "organization.deactivate"
        details: dict[str, object] = {"changes": changes}
        if action == "organization.deactivate":
            details["stopped_tasks"] = offboarding.on_deactivated(db, org, auth.user.id)
        _log(
            db,
            auth,
            ctx,
            action,
            organization_id=org.id,
            target_type="organization",
            target_id=org.id,
            details=details,
        )
        db.commit()
    return _org_out(db, [org])[0]


@router.get("/organizations/{org_id}/impact", response_model=OrganizationImpactOut)
def organization_impact(org_id: uuid.UUID, auth: PlatformAdmin, db: DB) -> OrganizationImpactOut:
    """What a deactivation would affect, shown before it is confirmed (Sprint 18)."""
    org = db.get(Organization, org_id)
    if org is None:
        raise not_found()
    return OrganizationImpactOut.model_validate(asdict(offboarding.impact(db, org)))


def _client(db: DB, org_id: uuid.UUID) -> Organization:
    org = db.get(Organization, org_id)
    if org is None or org.kind != OrganizationKind.CLIENT:
        raise not_found()
    return org


def _ending_out(db: DB, org: Organization) -> EndingOut:
    plan = offboarding.planned(db, org.id)
    refs = audit_svc.user_refs(db, [plan.created_by_user_id] if plan else [])
    return EndingOut(
        organization_id=org.id,
        organization_name=org.name,
        is_active=org.is_active,
        plan=(
            EndingPlanOut(
                planned_on=plan.planned_on,
                created_at=plan.created_at,
                created_by=refs.get(plan.created_by_user_id),
            )
            if plan
            else None
        ),
        export=EndingExportOut.model_validate(asdict(offboarding.latest_export(db, org.id))),
        **asdict(offboarding.impact(db, org)),
    )


@router.get("/organizations/{org_id}/ending", response_model=EndingOut)
def ending(org_id: uuid.UUID, auth: PlatformAdmin, db: DB) -> EndingOut:
    """The checklist for ending the relationship with a client (Sprint 18)."""
    return _ending_out(db, _client(db, org_id))


@router.put("/organizations/{org_id}/ending", response_model=EndingOut)
def plan_ending(
    org_id: uuid.UUID, body: EndingPlanIn, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> EndingOut:
    """Plan the date, or change it. The client's administrators are told."""
    org = _client(db, org_id)
    row = offboarding.plan(db, org, body.planned_on, auth.user)
    _log(
        db,
        auth,
        ctx,
        "organization.ending_planned",
        organization_id=org.id,
        target_type="organization",
        target_id=org.id,
        details={"planned_on": row.planned_on.isoformat()},
    )
    db.commit()
    return _ending_out(db, org)


@router.delete("/organizations/{org_id}/ending", response_model=EndingOut)
def withdraw_ending(org_id: uuid.UUID, auth: PlatformAdmin, db: DB, ctx: Ctx) -> EndingOut:
    org = _client(db, org_id)
    row = offboarding.withdraw(db, org, auth.user)
    if row is not None:
        _log(
            db,
            auth,
            ctx,
            "organization.ending_withdrawn",
            organization_id=org.id,
            target_type="organization",
            target_id=org.id,
            details={"planned_on": row.planned_on.isoformat()},
        )
        db.commit()
    return _ending_out(db, org)


# ---------------------------------------------------------------------------
# Provider ↔ client links
# ---------------------------------------------------------------------------


def _link_out(db: DB, links: list[ProviderClientLink]) -> list[LinkOut]:
    refs = audit_svc.user_refs(
        db, [uid for x in links for uid in (x.created_by_user_id, x.revoked_by_user_id)]
    )
    return [
        LinkOut(
            id=x.id,
            provider=audit_svc.org_ref(x.provider_organization),
            client=audit_svc.org_ref(x.client_organization),
            created_at=x.created_at,
            created_by=refs.get(x.created_by_user_id) if x.created_by_user_id else None,
            revoked_at=x.revoked_at,
            revoked_by=refs.get(x.revoked_by_user_id) if x.revoked_by_user_id else None,
            revocation_reason=x.revocation_reason,
        )
        for x in links
    ]


@router.get("/links", response_model=list[LinkOut])
def list_links(
    auth: PlatformAdmin,
    db: DB,
    organization_id: uuid.UUID | None = None,
    include_revoked: bool = True,
) -> list[LinkOut]:
    stmt = select(ProviderClientLink).options(
        selectinload(ProviderClientLink.provider_organization),
        selectinload(ProviderClientLink.client_organization),
    )
    if organization_id is not None:
        stmt = stmt.where(
            or_(
                ProviderClientLink.provider_organization_id == organization_id,
                ProviderClientLink.client_organization_id == organization_id,
            )
        )
    if not include_revoked:
        stmt = stmt.where(ProviderClientLink.revoked_at.is_(None))
    return _link_out(db, list(db.scalars(stmt.order_by(ProviderClientLink.created_at.desc()))))


@router.post("/links", response_model=LinkOut, status_code=status.HTTP_201_CREATED)
def create_link(body: LinkCreate, auth: PlatformAdmin, db: DB, ctx: Ctx) -> LinkOut:
    provider = db.get(Organization, body.provider_organization_id)
    client = db.get(Organization, body.client_organization_id)
    if provider is None or client is None:
        raise not_found()
    if provider.kind != OrganizationKind.PROVIDER or client.kind != OrganizationKind.CLIENT:
        raise AppError("organization.link_kinds_invalid", status.HTTP_422_UNPROCESSABLE_CONTENT)
    link = db.scalar(
        select(ProviderClientLink).where(
            ProviderClientLink.provider_organization_id == provider.id,
            ProviderClientLink.client_organization_id == client.id,
        )
    )
    if link is not None and link.revoked_at is None:
        raise AppError("resource.conflict", status.HTTP_409_CONFLICT)
    if link is None:
        link = ProviderClientLink(
            provider_organization_id=provider.id,
            client_organization_id=client.id,
            created_by_user_id=auth.user.id,
        )
        db.add(link)
        action = "organization.client_link"
    else:
        # Re-engagement: the link (and its audit history) is reactivated.
        link.revoked_at = None
        link.revoked_by_user_id = None
        link.revocation_reason = None
        link.created_by_user_id = auth.user.id
        action = "organization.client_link_reactivate"
    db.flush()
    _log(
        db,
        auth,
        ctx,
        action,
        organization_id=provider.id,
        target_type="organization",
        target_id=client.id,
        details={"link_id": str(link.id)},
    )
    db.commit()
    db.refresh(link)
    return _link_out(db, [link])[0]


@router.post("/links/{link_id}/revoke", response_model=LinkOut)
def revoke_link(
    link_id: uuid.UUID, body: LinkRevoke, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> LinkOut:
    """End an engagement. Audits become read-only and active authorizations are revoked,
    so the testing gate closes immediately."""
    link = db.get(ProviderClientLink, link_id)
    if link is None:
        raise not_found()
    if link.revoked_at is not None:
        raise AppError("organization.link_already_revoked", status.HTTP_409_CONFLICT)
    now = utcnow()
    link.revoked_at = now
    link.revoked_by_user_id = auth.user.id
    link.revocation_reason = body.reason
    audits = list(
        db.scalars(
            select(Audit).where(
                Audit.provider_organization_id == link.provider_organization_id,
                Audit.client_organization_id == link.client_organization_id,
            )
        )
    )
    revoked_auths = 0
    for audit in audits:
        for a in db.scalars(
            select(AuditAuthorization).where(
                AuditAuthorization.audit_id == audit.id,
                AuditAuthorization.status != AuthorizationStatus.REVOKED,
            )
        ):
            a.status = AuthorizationStatus.REVOKED
            a.revoked_at = now
            a.revoked_by_user_id = auth.user.id
            a.revocation_reason = body.reason
            revoked_auths += 1
            record_event(
                db,
                action="authorization.revoke",
                outcome="success",
                ctx=ctx,
                actor_user_id=auth.user.id,
                actor_email=auth.user.email,
                organization_id=audit.provider_organization_id,
                target_type="authorization",
                target_id=a.id,
                details={
                    "audit_id": str(audit.id),
                    "version": a.version,
                    "reason": body.reason,
                    "cause": "link_revoked",
                },
            )
            notifications.notify(
                db,
                notifications.team_users(db, audit.id)
                + notifications.org_users_with(
                    db, audit.client_organization_id, Permission.AUTHORIZATION_APPROVE
                ),
                NotificationKind.AUTHORIZATION_REVOKED,
                dedupe_key=f"authorization_revoked:{a.id}:revoke",
                audit_id=audit.id,
                params={"reference": audit.reference, "version": a.version},
                link=f"/app/audits/{audit.id}/authorizations",
                actor_id=auth.user.id,
            )
    _log(
        db,
        auth,
        ctx,
        "organization.client_unlink",
        organization_id=link.provider_organization_id,
        target_type="organization",
        target_id=link.client_organization_id,
        details={
            "link_id": str(link.id),
            "reason": body.reason,
            "audits": len(audits),
            "authorizations_revoked": revoked_auths,
        },
    )
    db.commit()
    db.refresh(link)
    return _link_out(db, [link])[0]


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------


def _user_out(u: User) -> AdminUserOut:
    return AdminUserOut(
        id=u.id,
        email=u.email,
        full_name=u.full_name,
        is_active=u.is_active,
        is_platform_admin=u.is_platform_admin,
        mfa_enabled=u.mfa_enabled,
        created_at=u.created_at,
        memberships=[
            AdminMembershipOut(
                organization=audit_svc.org_ref(m.organization), role=m.role, is_active=m.is_active
            )
            for m in u.memberships
        ],
    )


@router.get("/users", response_model=list[AdminUserOut])
def list_users(
    auth: PlatformAdmin,
    db: DB,
    q: Annotated[str | None, Query(max_length=100)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
) -> list[AdminUserOut]:
    stmt = (
        select(User)
        .options(selectinload(User.memberships).selectinload(Membership.organization))
        .where(User.removed_at.is_(None))
    )
    if q and q.strip():
        pattern = f"%{q.strip().replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(
            or_(User.email.ilike(pattern, escape="\\"), User.full_name.ilike(pattern, escape="\\"))
        )
    return [_user_out(u) for u in db.scalars(stmt.order_by(User.email).limit(limit))]


def _set_user_active(
    user_id: uuid.UUID,
    active: bool,
    auth: PlatformAdmin,
    db: DB,
    ctx: Ctx,
    reason: str | None = None,
) -> AdminUserOut:
    user = db.get(User, user_id)
    if user is None or user.removed_at is not None:
        raise not_found()
    if user.id == auth.user.id:
        raise AppError("admin.self_change", status.HTTP_403_FORBIDDEN)
    if user.is_active != active:
        if not active and user.is_platform_admin:
            platform_admins.refuse_last(db, user.id)
        details: dict[str, object] = {"email": user.email}
        if not active and (alone := administrators.last_in(db, user.id, lock=True)):
            # Nobody there could approve anything or invite a replacement (R106).
            details["reason"] = administrators.emergency(
                reason,
                platform_admin=True,
                code="admin.last_org_admin",
                organizations=", ".join(o.name for o in alone),
            )
            details["last_admin_of"] = [str(o.id) for o in alone]
        user.is_active = active
        revoked = 0 if active else revoke_all_sessions(db, user.id)
        _log(
            db,
            auth,
            ctx,
            "admin.user_reactivate" if active else "admin.user_deactivate",
            target_type="user",
            target_id=user.id,
            details={**details, "sessions_revoked": revoked},
        )
        db.commit()
        db.refresh(user)
    return _user_out(user)


@router.post("/users/{user_id}/deactivate", response_model=AdminUserOut)
def deactivate_user(
    user_id: uuid.UUID,
    auth: PlatformAdmin,
    db: DB,
    ctx: Ctx,
    body: UserDeactivate | None = None,
) -> AdminUserOut:
    return _set_user_active(user_id, False, auth, db, ctx, body.reason if body else None)


@router.get("/users/{user_id}/impact", response_model=UserImpactOut)
def user_impact(user_id: uuid.UUID, auth: PlatformAdmin, db: DB) -> UserImpactOut:
    """What a deactivation would leave behind, shown before it is confirmed."""
    if db.get(User, user_id) is None:
        raise not_found()
    return UserImpactOut(
        last_admin_of=[audit_svc.org_ref(o) for o in administrators.last_in(db, user_id)]
    )


@router.post("/users/{user_id}/reactivate", response_model=AdminUserOut)
def reactivate_user(user_id: uuid.UUID, auth: PlatformAdmin, db: DB, ctx: Ctx) -> AdminUserOut:
    return _set_user_active(user_id, True, auth, db, ctx)


@router.post(
    "/users/{user_id}/mfa-reset", response_model=AdminUserOut, dependencies=[MfaResetLimit]
)
def reset_user_mfa(
    user_id: uuid.UUID, body: MfaResetRequest, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> AdminUserOut:
    """Sprint 06.3: last-resort recovery when a person lost the authenticator *and*
    the recovery codes, after an out-of-band identity check. Removes the authenticator
    and every recovery code and closes every session. It is not an exemption: a user
    the policy requires MFA from (platform administrators, privileged roles) can do
    nothing but enroll a new authenticator at the next sign-in. Never on oneself;
    audited with the reason, logged at WARNING for alerting, and the user is told."""
    user = db.get(User, user_id)
    if user is None or user.removed_at is not None:
        raise not_found()
    if user.id == auth.user.id:
        raise AppError("admin.self_change", status.HTTP_403_FORBIDDEN)
    if not user.mfa_enabled and not user.mfa_pending_secret_encrypted:
        raise AppError("admin.mfa_not_enabled", status.HTTP_409_CONFLICT)
    user = lock_user(db, user.id)
    email_change.end_waiting(db, user.id)  # perhaps asked with the lost authenticator
    user.mfa_enabled = False
    user.mfa_secret_encrypted = None
    user.mfa_pending_secret_encrypted = None
    user.mfa_last_used_step = None
    codes = db.query(MfaRecoveryCode).filter(MfaRecoveryCode.user_id == user.id).delete()
    keys = user_keys.forget(db, user)
    revoked = revoke_all_sessions(db, user.id)
    _log(
        db,
        auth,
        ctx,
        "admin.user_mfa_reset",
        target_type="user",
        target_id=user.id,
        details={
            "email": user.email,
            "reason": body.reason,
            "recovery_codes_removed": codes,
            "keys_removed": keys,
            "sessions_revoked": revoked,
        },
    )
    db.commit()
    logger.warning(
        "mfa reset by administrator",
        extra={"target_user_id": str(user.id), "actor_user_id": str(auth.user.id)},
    )
    notifications.notify_mfa_changed(user, "mfa_reset")
    db.refresh(user)
    return _user_out(user)


# ---------------------------------------------------------------------------
# Stored files
# ---------------------------------------------------------------------------


@router.get("/stored-files", response_model=StoredFilesOut)
def stored_files(auth: PlatformAdmin, db: DB) -> StoredFilesOut:
    """How many there are, with which key, and what the regular check found (Sprint 23)."""
    return StoredFilesOut.model_validate(checks.overview(db))


# ---------------------------------------------------------------------------
# Administration history
# ---------------------------------------------------------------------------


@router.get("/audit-events", response_model=list[AuditEventOut])
def admin_history(
    auth: PlatformAdmin,
    db: DB,
    filters: LogFilters,
    action: Annotated[str | None, Query(max_length=64, pattern=r"^[a-z_.]+$")] = None,
    organization_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[AuditEventOut]:
    """Administrative operations: organisations, links, memberships, invitations, user
    (de)activation, removals of people and denied authorization attempts. What happens in
    a client's audits is not here."""
    return reading.platform_page(db, organization_id, filters, limit, action)


@router.post("/audit-events/file", dependencies=[DownloadLimit])
def admin_history_file(
    body: LogFileIn,
    auth: PlatformAdmin,
    db: DB,
    ctx: Ctx,
    organization_id: uuid.UUID | None = None,
) -> StreamingResponse:
    return log_files.answer(db, auth, ctx, body, None, organization_id)
