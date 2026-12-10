"""Asset inventory of a client organisation.

Accessible to members of the client organisation and to members of provider
organisations linked to it. ``source`` is derived from the creator's side and is
never taken from input; technical verification is a separate, provider-only action
and is reset when a technical identifier changes.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, status
from sqlalchemy import func, or_, select

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.ratelimit import WriteLimit
from app.core.audit_domain import (
    AssetEnvironment,
    AssetSource,
    AssetType,
    Criticality,
    VerificationStatus,
)
from app.core.errors import AppError, not_found
from app.core.rbac import Permission
from app.db.base import utcnow
from app.models import Asset, AssetCriticalityHistory, Audit
from app.schemas.assets import (
    AssetCreate,
    AssetOut,
    AssetUpdate,
    AssetVerify,
    InventoryPermissions,
)
from app.schemas.audits import Page
from app.services.audit import record_event
from app.services.engagement_access import InventoryAccess, load_inventory_access

router = APIRouter(
    prefix="/organizations/{org_id}/assets", tags=["assets"], dependencies=[WriteLimit]
)

TECHNICAL_FIELDS = ("ip_address", "hostname", "operating_system")


def _log(
    db: DB, access: InventoryAccess, action: str, ctx: Ctx, asset: Asset, details: dict[str, object]
) -> None:
    payload: dict[str, object] = {"asset_name": asset.name, **details}
    if asset.audit_id:
        payload["audit_id"] = str(asset.audit_id)
    record_event(
        db,
        action=action,
        outcome="success",
        ctx=ctx,
        actor_user_id=access.auth.user.id,
        actor_email=access.auth.user.email,
        organization_id=access.organization.id,
        target_type="asset",
        target_id=asset.id,
        details=payload,
    )


def _check_audit(db: DB, org_id: uuid.UUID, audit_id: uuid.UUID | None) -> None:
    if audit_id is None:
        return
    exists = db.scalar(
        select(Audit.id).where(Audit.id == audit_id, Audit.client_organization_id == org_id)
    )
    if exists is None:
        raise AppError("asset.invalid_audit", status.HTTP_422_UNPROCESSABLE_CONTENT)


def _get(db: DB, access: InventoryAccess, asset_id: uuid.UUID) -> Asset:
    asset = db.scalar(
        select(Asset).where(Asset.id == asset_id, Asset.organization_id == access.organization.id)
    )
    if asset is None:
        raise not_found()
    return asset


@router.get("", response_model=Page[AssetOut])
def list_assets(
    org_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    q: Annotated[str | None, Query(max_length=100)] = None,
    asset_type: AssetType | None = None,
    environment: AssetEnvironment | None = None,
    criticality: Criticality | None = None,
    verification_status: VerificationStatus | None = None,
    audit_id: uuid.UUID | None = None,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 25,
) -> Page[AssetOut]:
    access = load_inventory_access(db, auth, org_id)
    stmt = select(Asset).where(Asset.organization_id == access.organization.id)
    if q and q.strip():
        pattern = f"%{q.strip().replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(
            or_(
                Asset.name.ilike(pattern, escape="\\"),
                Asset.hostname.ilike(pattern, escape="\\"),
                Asset.ip_address.ilike(pattern, escape="\\"),
                Asset.owner_name.ilike(pattern, escape="\\"),
            )
        )
    for column, value in (
        (Asset.asset_type, asset_type),
        (Asset.environment, environment),
        (Asset.criticality, criticality),
        (Asset.verification_status, verification_status),
        (Asset.audit_id, audit_id),
    ):
        if value is not None:
            stmt = stmt.where(column == value)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(Asset.name, Asset.id).offset((page - 1) * page_size).limit(page_size)
    )
    return Page[AssetOut](
        items=[AssetOut.model_validate(a) for a in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post("", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
def create_asset(
    org_id: uuid.UUID, body: AssetCreate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> Asset:
    access = load_inventory_access(db, auth, org_id)
    access.require(Permission.ASSET_MANAGE, db, ctx)
    _check_audit(db, access.organization.id, body.audit_id)
    source = (
        AssetSource.CLIENT_DECLARED
        if access.acts_as_client(Permission.ASSET_MANAGE)
        else AssetSource.AUDITOR_DOCUMENTED
    )
    data = body.model_dump()
    if data.get("owner_email"):
        data["owner_email"] = str(data["owner_email"])
    asset = Asset(
        organization_id=access.organization.id,
        source=source,
        verification_status=VerificationStatus.UNVERIFIED,
        created_by_user_id=auth.user.id,
        **data,
    )
    db.add(asset)
    db.flush()
    _log(
        db,
        access,
        "asset.create",
        ctx,
        asset,
        {"asset_type": asset.asset_type.value, "source": source.value},
    )
    db.commit()
    db.refresh(asset)
    return asset


@router.get("/permissions", response_model=InventoryPermissions)
def inventory_permissions(org_id: uuid.UUID, auth: CurrentAuth, db: DB) -> InventoryPermissions:
    """What the caller may do in this inventory (UI hint; every write re-checks)."""
    access = load_inventory_access(db, auth, org_id)
    return InventoryPermissions(
        manage=access.can(Permission.ASSET_MANAGE),
        verify=access.can(Permission.ASSET_VERIFY),
    )


@router.get("/{asset_id}", response_model=AssetOut)
def get_asset(org_id: uuid.UUID, asset_id: uuid.UUID, auth: CurrentAuth, db: DB) -> Asset:
    return _get(db, load_inventory_access(db, auth, org_id), asset_id)


@router.patch("/{asset_id}", response_model=AssetOut)
def update_asset(
    org_id: uuid.UUID,
    asset_id: uuid.UUID,
    body: AssetUpdate,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> Asset:
    access = load_inventory_access(db, auth, org_id)
    access.require(Permission.ASSET_MANAGE, db, ctx)
    asset = _get(db, access, asset_id)
    data = body.model_dump(exclude_unset=True)
    if "audit_id" in data:
        _check_audit(db, access.organization.id, data["audit_id"])
    if data.get("owner_email"):
        data["owner_email"] = str(data["owner_email"])
    changed = [k for k, v in data.items() if getattr(asset, k) != v]
    if "criticality" in changed:
        # Sprint 05: criticality feeds the risk engine; keep its history.
        db.add(
            AssetCriticalityHistory(
                organization_id=asset.organization_id,
                asset_id=asset.id,
                changed_by_user_id=auth.user.id,
                previous={"criticality": asset.criticality.value},
                current={"criticality": Criticality(data["criticality"]).value},
                justification=None,
            )
        )
    for key in changed:
        setattr(asset, key, data[key])
    reset = False
    if any(k in TECHNICAL_FIELDS for k in changed) and (
        asset.verification_status == VerificationStatus.VERIFIED
    ):
        # Verified facts no longer describe the asset: back to "declared".
        asset.verification_status = VerificationStatus.UNVERIFIED
        asset.last_verified_at = None
        asset.verified_by_user_id = None
        asset.verification_method = None
        reset = True
    if changed:
        _log(
            db, access, "asset.update", ctx, asset, {"fields": changed, "verification_reset": reset}
        )
        db.commit()
        db.refresh(asset)
    return asset


@router.post("/{asset_id}/verification", response_model=AssetOut)
def verify_asset(
    org_id: uuid.UUID,
    asset_id: uuid.UUID,
    body: AssetVerify,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> Asset:
    """Record that an auditor verified the asset's technical details (provider only)."""
    access = load_inventory_access(db, auth, org_id)
    access.require(Permission.ASSET_VERIFY, db, ctx)
    asset = _get(db, access, asset_id)
    asset.verification_status = VerificationStatus.VERIFIED
    asset.last_verified_at = utcnow()
    asset.verified_by_user_id = auth.user.id
    asset.verification_method = body.method
    _log(db, access, "asset.verify", ctx, asset, {"method": body.method[:200]})
    db.commit()
    db.refresh(asset)
    return asset
