"""Asset business context and software inventory (Sprint 05).

Both live in the client organisation's inventory (same access rules as assets:
client members and linked providers; cross-organisation access is 404).

* business context (exposure and impact levels) feeds the risk engine; every change is
  kept in ``asset_criticality_history`` with its author and justification;
* software items record *who* stated a product/version and *on what evidence*. Only a
  provider user with ``asset:verify`` can mark a CPE identity or a version as verified
  (auditor_verified). A version change never closes a vulnerability: it flags the
  related matches for review.
* Sprint 05.1 — ``agent_collected`` items are written only by the platform from a signed
  inventory task. Nobody can create one through the API; their version and provenance
  are read-only (a new collection updates them). The client cannot change or retire
  them; an auditor may only set / verify the CPE identity, record a verification and
  retire an item with a justification.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, status
from sqlalchemy import select

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.listing import cap
from app.api.ratelimit import WriteLimit
from app.core.errors import AppError, not_found
from app.core.rbac import Permission
from app.core.vuln import SoftwareSource
from app.db.base import utcnow
from app.models import Asset, Audit, TechnicalEvidence
from app.models.vulnerability import (
    AssetCriticalityHistory,
    AssetSoftware,
    SoftwareInventoryCollection,
)
from app.schemas.vulnerabilities import (
    BusinessContext,
    BusinessContextOut,
    CriticalityHistoryOut,
    InventoryCollectionOut,
    NoteIn,
    SoftwareCreate,
    SoftwareOut,
    SoftwareUpdate,
    SoftwareVerify,
)
from app.services.audit import record_event
from app.services.engagement_access import InventoryAccess, load_inventory_access
from app.services.vuln.workflow import flag_software_change, parse_cpe_identity

router = APIRouter(
    prefix="/organizations/{org_id}/assets/{asset_id}",
    tags=["asset-vulnerability-context"],
    dependencies=[WriteLimit],
)

CONTEXT_FIELDS = (
    "exposure",
    "operational_impact",
    "financial_impact",
    "availability_impact",
    "data_sensitivity",
    "confidentiality_impact",
    "integrity_impact",
    "continuity_importance",
    "business_context_note",
)
CLIENT_SOURCES = {SoftwareSource.CLIENT_DECLARED, SoftwareSource.CLIENT_DOCUMENT}
PROVIDER_SOURCES = {
    SoftwareSource.CLIENT_DOCUMENT,
    SoftwareSource.SCANNER_BANNER,
    SoftwareSource.AUDITOR_VERIFIED,
}


def _asset(db: DB, access: InventoryAccess, asset_id: uuid.UUID) -> Asset:
    asset = db.scalar(
        select(Asset).where(Asset.id == asset_id, Asset.organization_id == access.organization.id)
    )
    if asset is None:
        raise not_found()
    return asset


def _log(
    db: DB,
    access: InventoryAccess,
    ctx: Ctx,
    action: str,
    target_type: str,
    target_id: uuid.UUID,
    details: dict[str, Any],
) -> None:
    record_event(
        db,
        action=action,
        outcome="success",
        ctx=ctx,
        actor_user_id=access.auth.user.id,
        actor_email=access.auth.user.email,
        organization_id=access.organization.id,
        target_type=target_type,
        target_id=target_id,
        details=details,
    )


def _context(asset: Asset) -> BusinessContextOut:
    return BusinessContextOut(
        asset_id=asset.id,
        criticality=asset.criticality.value,
        owner_name=asset.owner_name,
        **{k: getattr(asset, k) for k in CONTEXT_FIELDS},
    )


def snapshot(asset: Asset) -> dict[str, Any]:
    data = {k: getattr(asset, k) for k in CONTEXT_FIELDS}
    data["criticality"] = asset.criticality
    return {k: (v.value if hasattr(v, "value") else v) for k, v in data.items()}


@router.get("/business-context", response_model=BusinessContextOut)
def get_context(
    org_id: uuid.UUID, asset_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> BusinessContextOut:
    access = load_inventory_access(db, auth, org_id)
    return _context(_asset(db, access, asset_id))


@router.put("/business-context", response_model=BusinessContextOut)
def put_context(
    org_id: uuid.UUID,
    asset_id: uuid.UUID,
    body: BusinessContext,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> BusinessContextOut:
    access = load_inventory_access(db, auth, org_id)
    access.require(Permission.ASSET_MANAGE, db, ctx)
    asset = _asset(db, access, asset_id)
    before = snapshot(asset)
    data = body.model_dump(exclude={"justification"})
    for key, value in data.items():
        setattr(asset, key, value)
    after = snapshot(asset)
    if before != after:
        db.add(
            AssetCriticalityHistory(
                organization_id=asset.organization_id,
                asset_id=asset.id,
                changed_by_user_id=auth.user.id,
                previous=before,
                current=after,
                justification=body.justification,
            )
        )
        _log(
            db,
            access,
            ctx,
            "asset.business_context",
            "asset",
            asset.id,
            {"fields": [k for k in after if before.get(k) != after[k]]},
        )
        db.commit()
        db.refresh(asset)
    return _context(asset)


@router.get("/criticality-history", response_model=list[CriticalityHistoryOut])
def context_history(
    org_id: uuid.UUID, asset_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> list[AssetCriticalityHistory]:
    access = load_inventory_access(db, auth, org_id)
    asset = _asset(db, access, asset_id)
    return list(
        db.scalars(
            select(AssetCriticalityHistory)
            .where(
                AssetCriticalityHistory.asset_id == asset.id,
                AssetCriticalityHistory.organization_id == asset.organization_id,
            )
            .order_by(AssetCriticalityHistory.changed_at.desc())
        )
    )


@router.get("/software", response_model=list[SoftwareOut])
def list_software(
    org_id: uuid.UUID, asset_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> list[AssetSoftware]:
    access = load_inventory_access(db, auth, org_id)
    asset = _asset(db, access, asset_id)
    return list(
        db.scalars(
            select(AssetSoftware)
            .where(
                AssetSoftware.asset_id == asset.id,
                AssetSoftware.organization_id == asset.organization_id,
            )
            .order_by(AssetSoftware.retired_at.is_not(None), AssetSoftware.product)
        )
    )


def _check_evidence(db: DB, asset: Asset, evidence_id: uuid.UUID | None) -> None:
    if evidence_id is None:
        return
    ev = db.get(TechnicalEvidence, evidence_id)
    audit = db.get(Audit, ev.audit_id) if ev else None
    if ev is None or audit is None or audit.client_organization_id != asset.organization_id:
        raise not_found()


@router.post("/software", response_model=SoftwareOut, status_code=status.HTTP_201_CREATED)
def create_software(
    org_id: uuid.UUID,
    asset_id: uuid.UUID,
    body: SoftwareCreate,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> AssetSoftware:
    access = load_inventory_access(db, auth, org_id)
    access.require(Permission.ASSET_MANAGE, db, ctx)
    asset = _asset(db, access, asset_id)
    client_side = access.acts_as_client(Permission.ASSET_MANAGE)
    allowed = CLIENT_SOURCES if client_side else PROVIDER_SOURCES
    if body.source not in allowed:
        raise AppError("vuln.software_source_not_allowed", status.HTTP_403_FORBIDDEN)
    if body.source == SoftwareSource.AUDITOR_VERIFIED:
        access.require(Permission.ASSET_VERIFY, db, ctx)
    _check_evidence(db, asset, body.technical_evidence_id)
    cpe_vendor, cpe_product = parse_cpe_identity(body.cpe)
    verified = body.source == SoftwareSource.AUDITOR_VERIFIED
    sw = AssetSoftware(
        organization_id=asset.organization_id,
        asset_id=asset.id,
        vendor=body.vendor,
        product=body.product,
        version=body.version,
        cpe=body.cpe,
        cpe_vendor=cpe_vendor,
        cpe_product=cpe_product,
        cpe_verified=False,  # a CPE identity is verified by an explicit action only
        source=body.source,
        evidence={"note": body.evidence_note} if body.evidence_note else {},
        technical_evidence_id=body.technical_evidence_id,
        observed_at=body.observed_at,
        created_by_user_id=auth.user.id,
        verified_by_user_id=auth.user.id if verified else None,
        verified_at=utcnow() if verified else None,
    )
    db.add(sw)
    db.flush()
    _log(
        db,
        access,
        ctx,
        "asset.software_create",
        "asset_software",
        sw.id,
        {
            "asset_id": str(asset.id),
            "product": sw.product,
            "version": sw.version,
            "source": sw.source.value,
        },
    )
    db.commit()
    db.refresh(sw)
    return sw


def _collected_guard(access: InventoryAccess, sw: AssetSoftware) -> None:
    """Collected items: the client can never change them (provenance is the platform's)."""
    if sw.source == SoftwareSource.AGENT_COLLECTED and access.acts_as_client(
        Permission.ASSET_MANAGE
    ):
        raise AppError("vuln.collected_software_readonly", status.HTTP_403_FORBIDDEN)


def _software(db: DB, asset: Asset, software_id: uuid.UUID) -> AssetSoftware:
    sw = db.scalar(
        select(AssetSoftware).where(
            AssetSoftware.id == software_id,
            AssetSoftware.asset_id == asset.id,
            AssetSoftware.organization_id == asset.organization_id,
        )
    )
    if sw is None:
        raise not_found()
    return sw


@router.patch("/software/{software_id}", response_model=SoftwareOut)
def update_software(
    org_id: uuid.UUID,
    asset_id: uuid.UUID,
    software_id: uuid.UUID,
    body: SoftwareUpdate,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> AssetSoftware:
    access = load_inventory_access(db, auth, org_id)
    access.require(Permission.ASSET_MANAGE, db, ctx)
    asset = _asset(db, access, asset_id)
    sw = _software(db, asset, software_id)
    if sw.retired_at is not None:
        raise AppError("vuln.software_retired", status.HTTP_409_CONFLICT)
    _collected_guard(access, sw)
    data = body.model_dump(exclude_unset=True, exclude={"justification"})
    collected = sw.source == SoftwareSource.AGENT_COLLECTED
    if collected and ("version" in data or "observed_at" in data):
        # What the host reported is changed only by a new collection.
        raise AppError("vuln.collected_software_readonly", status.HTTP_409_CONFLICT)
    before = {"version": sw.version, "cpe": sw.cpe}
    if "cpe" in data:
        sw.cpe_vendor, sw.cpe_product = parse_cpe_identity(data["cpe"])
        sw.cpe = data["cpe"]
        sw.cpe_verified = False
        if collected:
            # The auditor's identity replaces the curated map's proposal.
            sw.evidence = {
                **sw.evidence,
                "mapping": {
                    **(sw.evidence.get("mapping") or {}),
                    "cpe": [],
                    "overridden": True,
                    "overridden_by_user_id": str(auth.user.id),
                },
            }
    if "version" in data:
        sw.version = (data["version"] or "").strip() or None
    if "evidence_note" in data:
        sw.evidence = {**sw.evidence, "note": data["evidence_note"]}
    if "observed_at" in data:
        sw.observed_at = data["observed_at"]
    after = {"version": sw.version, "cpe": sw.cpe}
    flagged = 0
    if before != after:
        # The statement changed: its earlier verification no longer applies.
        if sw.source == SoftwareSource.AUDITOR_VERIFIED:
            sw.source = (
                SoftwareSource.CLIENT_DECLARED
                if access.acts_as_client(Permission.ASSET_MANAGE)
                else SoftwareSource.CLIENT_DOCUMENT
            )
            sw.verified_at = None
            sw.verified_by_user_id = None
        flagged = flag_software_change(
            db,
            sw,
            auth.user.id,
            {"previous": before, "current": after, "justification": body.justification},
        )
    _log(
        db,
        access,
        ctx,
        "asset.software_update",
        "asset_software",
        sw.id,
        {
            "previous": before,
            "current": after,
            "matches_flagged": flagged,
            "justification": body.justification[:500],
        },
    )
    db.commit()
    db.refresh(sw)
    return sw


@router.post("/software/{software_id}/verification", response_model=SoftwareOut)
def verify_software(
    org_id: uuid.UUID,
    asset_id: uuid.UUID,
    software_id: uuid.UUID,
    body: SoftwareVerify,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> AssetSoftware:
    """Auditor verification (provider only): CPE identity and/or version."""
    access = load_inventory_access(db, auth, org_id)
    access.require(Permission.ASSET_VERIFY, db, ctx)
    asset = _asset(db, access, asset_id)
    sw = _software(db, asset, software_id)
    if body.cpe_verified and not sw.cpe:
        raise AppError("vuln.invalid_cpe", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if body.version_verified and not sw.version:
        raise AppError("vuln.version_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    sw.cpe_verified = body.cpe_verified
    collected = sw.source == SoftwareSource.AGENT_COLLECTED
    if body.version_verified and not collected:
        sw.source = SoftwareSource.AUDITOR_VERIFIED
    sw.verified_by_user_id = auth.user.id
    sw.verified_at = utcnow()
    sw.evidence = {**sw.evidence, "verification_method": body.method}
    if collected:
        # A collected item stays "collected" (its provenance is kept); the auditor's
        # check is recorded next to it. Its distribution version is still never read
        # as an upstream version by the matching rule.
        sw.evidence = {**sw.evidence, "version_verified": body.version_verified}
    _log(
        db,
        access,
        ctx,
        "asset.software_verify",
        "asset_software",
        sw.id,
        {
            "cpe_verified": body.cpe_verified,
            "version_verified": body.version_verified,
            "method": body.method[:500],
        },
    )
    db.commit()
    db.refresh(sw)
    return sw


@router.post("/software/{software_id}/retire", response_model=SoftwareOut)
def retire_software(
    org_id: uuid.UUID,
    asset_id: uuid.UUID,
    software_id: uuid.UUID,
    body: NoteIn,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> AssetSoftware:
    """The product is no longer installed. Kept for history; matches are flagged for
    review, never closed automatically."""
    access = load_inventory_access(db, auth, org_id)
    access.require(Permission.ASSET_MANAGE, db, ctx)
    asset = _asset(db, access, asset_id)
    sw = _software(db, asset, software_id)
    if sw.retired_at is not None:
        raise AppError("vuln.software_retired", status.HTTP_409_CONFLICT)
    _collected_guard(access, sw)
    sw.retired_at = utcnow()
    sw.retired_reason = "manual"
    flagged = flag_software_change(
        db, sw, auth.user.id, {"retired": True, "justification": body.note}
    )
    _log(
        db,
        access,
        ctx,
        "asset.software_retire",
        "asset_software",
        sw.id,
        {"matches_flagged": flagged, "justification": body.note[:500]},
    )
    db.commit()
    db.refresh(sw)
    return sw


@router.get("/inventory-collections", response_model=list[InventoryCollectionOut])
def list_collections(
    org_id: uuid.UUID, asset_id: uuid.UUID, auth: CurrentAuth, db: DB
) -> list[SoftwareInventoryCollection]:
    """Inventory collections for one asset (newest first), with their provenance."""
    access = load_inventory_access(db, auth, org_id)
    asset = _asset(db, access, asset_id)
    return list(
        db.scalars(
            select(SoftwareInventoryCollection)
            .where(
                SoftwareInventoryCollection.asset_id == asset.id,
                SoftwareInventoryCollection.organization_id == asset.organization_id,
            )
            .order_by(SoftwareInventoryCollection.received_at.desc())
            .limit(cap(200))
        )
    )
