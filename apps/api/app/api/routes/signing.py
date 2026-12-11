"""Signing administration (Sprint 06.2): signer profiles, signing policy, trusted lists.

* ``/organizations/{org_id}/signing/policy``: the provider organisation's signing
  policy (who may sign relative to the approver; whether the test sandbox also needs a
  signer profile). Organisation administrators only (``org:manage``).
* ``/organizations/{org_id}/signing/profiles``: who may sign with which provider. The
  certificate identifier (subject serialNumber of the signer's qualified certificate)
  is stored only as a SHA-256 with a 4-character hint. Registered by an administrator,
  never by the signer; revoked, never deleted.
* ``/admin/trusted-lists``: the state of the EU trusted lists (platform administrators).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, status
from pydantic import Field
from sqlalchemy import select

from app.api.deps import DB, Ctx, PlatformAdmin, TenantContext, require_permission
from app.api.ratelimit import AdminLimit
from app.core.errors import AppError, not_found
from app.core.rbac import OrganizationKind, Permission
from app.db.base import utcnow
from app.models import Membership, ReportSignerProfile, ReportSigningPolicy, TrustedListSnapshot
from app.schemas.common import ApiModel
from app.services.audit import record_event
from app.services.reports import workflow as wf
from app.services.reports.signature import identifier_sha256

router = APIRouter(
    prefix="/organizations/{org_id}/signing", tags=["signing"], dependencies=[AdminLimit]
)
admin_router = APIRouter(prefix="/admin", tags=["platform administration"])

OrgManage = Annotated[TenantContext, Depends(require_permission(Permission.ORG_MANAGE))]
OrgRead = Annotated[TenantContext, Depends(require_permission(Permission.ORG_READ))]


class PolicyIn(ApiModel):
    signer_rule: Literal["ANY_REPORT_MANAGER", "APPROVER", "NOT_APPROVER"]
    require_signer_profile: bool = True


class PolicyOut(ApiModel):
    signer_rule: str
    require_signer_profile: bool
    source: str


class ProfileIn(ApiModel):
    user_id: uuid.UUID
    provider: str = Field(min_length=2, max_length=40, pattern=r"^[a-z0-9_]+$")
    # The subject serialNumber of the signer's qualified certificate (e.g. PNORO-...).
    certificate_identifier: str = Field(min_length=4, max_length=64)


class ProfileOut(ApiModel):
    id: uuid.UUID
    user_id: uuid.UUID
    provider: str
    identifier_hint: str
    registered_by_user_id: uuid.UUID
    registered_at: datetime
    revoked_at: datetime | None


def _provider_org(tenant: TenantContext) -> None:
    if tenant.organization.kind != OrganizationKind.PROVIDER:
        raise AppError("signing.provider_only", status.HTTP_409_CONFLICT)


def _profile_out(p: ReportSignerProfile) -> ProfileOut:
    return ProfileOut(
        id=p.id,
        user_id=p.user_id,
        provider=p.provider,
        identifier_hint=p.identifier_hint,
        registered_by_user_id=p.registered_by_user_id,
        registered_at=p.registered_at,
        revoked_at=p.revoked_at,
    )


def _log(
    db: DB, tenant: TenantContext, ctx: Ctx, action: str, target: Any, details: dict[str, Any]
) -> None:
    record_event(
        db,
        action=action,
        outcome="success",
        ctx=ctx,
        actor_user_id=tenant.auth.user.id,
        actor_email=tenant.auth.user.email,
        organization_id=tenant.organization.id,
        target_type="signing",
        target_id=str(target),
        details=details,
    )


@router.get("/policy", response_model=PolicyOut)
def get_policy(tenant: OrgRead, db: DB) -> PolicyOut:
    return PolicyOut(**wf.signing_policy(db, tenant.organization.id))


@router.put("/policy", response_model=PolicyOut)
def put_policy(body: PolicyIn, tenant: OrgManage, db: DB, ctx: Ctx) -> PolicyOut:
    _provider_org(tenant)
    row = db.get(ReportSigningPolicy, tenant.organization.id)
    before = wf.signing_policy(db, tenant.organization.id)
    if row is None:
        row = ReportSigningPolicy(organization_id=tenant.organization.id)
        db.add(row)
    row.signer_rule = body.signer_rule
    row.require_signer_profile = body.require_signer_profile
    row.updated_by_user_id = tenant.auth.user.id
    row.updated_at = utcnow()
    db.flush()
    _log(
        db,
        tenant,
        ctx,
        "signing.policy_update",
        tenant.organization.id,
        {"before": before, "after": body.model_dump()},
    )
    db.commit()
    return PolicyOut(**wf.signing_policy(db, tenant.organization.id))


@router.get("/profiles", response_model=list[ProfileOut])
def list_profiles(tenant: OrgManage, db: DB) -> list[ProfileOut]:
    rows = db.scalars(
        select(ReportSignerProfile)
        .where(ReportSignerProfile.organization_id == tenant.organization.id)
        .order_by(ReportSignerProfile.registered_at)
    ).all()
    return [_profile_out(p) for p in rows]


@router.post("/profiles", response_model=ProfileOut, status_code=status.HTTP_201_CREATED)
def create_profile(body: ProfileIn, tenant: OrgManage, db: DB, ctx: Ctx) -> ProfileOut:
    _provider_org(tenant)
    if body.user_id == tenant.auth.user.id:
        raise AppError("signing.self_registration", status.HTTP_403_FORBIDDEN)
    member = db.scalar(
        select(Membership).where(
            Membership.organization_id == tenant.organization.id,
            Membership.user_id == body.user_id,
            Membership.is_active.is_(True),
        )
    )
    if member is None:
        raise not_found()
    digest = identifier_sha256(body.certificate_identifier)
    assert digest is not None
    existing = wf.active_signer_profile(db, tenant.organization.id, body.user_id, body.provider)
    if existing is not None:
        raise AppError("signing.profile_exists", status.HTTP_409_CONFLICT)
    row = ReportSignerProfile(
        organization_id=tenant.organization.id,
        user_id=body.user_id,
        provider=body.provider,
        identifier_sha256=digest,
        identifier_hint="…" + body.certificate_identifier.strip()[-4:],
        registered_by_user_id=tenant.auth.user.id,
    )
    db.add(row)
    db.flush()
    _log(
        db,
        tenant,
        ctx,
        "signing.profile_create",
        row.id,
        {"user_id": str(body.user_id), "provider": body.provider},
    )
    db.commit()
    return _profile_out(row)


@router.post("/profiles/{profile_id}/revoke", response_model=ProfileOut)
def revoke_profile(profile_id: uuid.UUID, tenant: OrgManage, db: DB, ctx: Ctx) -> ProfileOut:
    row = db.get(ReportSignerProfile, profile_id)
    if row is None or row.organization_id != tenant.organization.id:
        raise not_found()
    if row.revoked_at is not None:
        raise AppError("signing.profile_revoked", status.HTTP_409_CONFLICT)
    row.revoked_at = utcnow()
    row.revoked_by_user_id = tenant.auth.user.id
    db.flush()
    _log(db, tenant, ctx, "signing.profile_revoke", row.id, {"user_id": str(row.user_id)})
    db.commit()
    return _profile_out(row)


class TrustedListOut(ApiModel):
    id: uuid.UUID
    kind: str
    territory: str
    status: str
    reason: str | None
    sequence_number: int | None
    issued_at: datetime | None
    next_update: datetime | None
    sha256: str | None
    signer_subject: str | None
    verified_with: str | None
    service_count: int
    fetched_at: datetime


@admin_router.get("/trusted-lists", response_model=list[TrustedListOut])
def trusted_lists(_: PlatformAdmin, db: DB) -> list[TrustedListOut]:
    rows = db.scalars(
        select(TrustedListSnapshot).order_by(TrustedListSnapshot.fetched_at.desc()).limit(50)
    ).all()
    return [
        TrustedListOut(
            id=r.id,
            kind=r.kind,
            territory=r.territory,
            status=r.status,
            reason=r.reason,
            sequence_number=r.sequence_number,
            issued_at=r.issued_at,
            next_update=r.next_update,
            sha256=r.sha256,
            signer_subject=r.signer_subject,
            verified_with=r.verified_with,
            service_count=r.service_count,
            fetched_at=r.fetched_at,
        )
        for r in rows
    ]
