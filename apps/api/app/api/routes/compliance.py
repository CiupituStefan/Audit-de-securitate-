"""Versioned compliance catalogues (Sprint 06.1, R25).

* ``GET /compliance/catalogs``: the global catalogues and those of the caller's
  organisations, with provenance, licence, verification and completeness.
* ``GET /compliance/catalogs/{id}``: one catalogue with its controls and events.
* ``POST /organizations/{org_id}/compliance/catalogs``: an organisation administrator
  imports the organisation's own LICENSED or CLIENT_PROVIDED catalogue (from a file, with
  a preview: ``routes/control_lists.py``).
* ``POST /compliance/catalogs/{id}/review``: review event (platform administrator for a
  global catalogue, organisation administrator for the organisation's own).
* ``GET/POST /compliance/mappings``: correspondences between controls; always flagged as
  needing specialist interpretation.

The global catalogues are loaded from the committed official bundle by the
``compliance-seed`` command, never through the API.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.ratelimit import WriteLimit
from app.core.compliance import ContentClass
from app.core.errors import AppError, not_found
from app.core.rbac import Permission, has_permission
from app.models.compliance import (
    ComplianceCatalog,
    ComplianceCatalogControl,
    ComplianceCatalogEvent,
    ComplianceMapping,
)
from app.services.audit import record_event
from app.services.compliance import catalogs as cat
from app.services.engagement_access import active_role_in

router = APIRouter(tags=["compliance"], dependencies=[WriteLimit])


class CatalogOut(BaseModel):
    id: uuid.UUID
    framework: str
    name: str
    version: str
    language: str
    revision: int
    content_class: str
    organization_id: uuid.UUID | None
    publisher: str
    source_url: str
    source_document: str | None
    source_sha256: str | None
    source_retrieved_at: datetime | None
    published_on: str | None
    licence: str
    usage_rights: str
    text_included: bool
    verification_status: str
    effective_status: str
    verification_note: str | None
    completeness: str
    completeness_note: str | None
    requires_human_interpretation: bool
    content_sha256: str
    supersedes_id: uuid.UUID | None
    imported_at: datetime
    control_count: int


class ControlOut(BaseModel):
    control_id: str
    parent_control_id: str | None
    position: int
    kind: str
    title: str | None
    body: str | None
    title_translations: dict[str, str]
    requires_interpretation: bool
    source_ref: str | None


class EventOut(BaseModel):
    kind: str
    actor_user_id: uuid.UUID | None
    details: dict[str, Any]
    at: datetime


class CatalogDetail(CatalogOut):
    controls: list[ControlOut]
    events: list[EventOut]


class ControlIn(BaseModel):
    control_id: str = Field(min_length=1, max_length=60)
    parent_control_id: str | None = Field(default=None, max_length=60)
    kind: str = "NORMATIVE"
    title: str | None = Field(default=None, max_length=2000)
    body: str | None = Field(default=None, max_length=20000)
    title_translations: dict[str, str] = Field(default_factory=dict)
    requires_interpretation: bool = True
    source_ref: str | None = Field(default=None, max_length=200)


class CatalogImportIn(BaseModel):
    framework: str = Field(pattern=r"^[a-z0-9_]{2,32}$")
    name: str = Field(min_length=2, max_length=200)
    version: str = Field(min_length=1, max_length=40)
    language: str = Field(pattern=r"^[a-z]{2}(-[A-Z]{2})?$")
    content_class: str
    publisher: str = Field(min_length=2, max_length=200)
    source_url: str = Field(min_length=3, max_length=500)
    source_document: str | None = Field(default=None, max_length=300)
    source_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    published_on: str | None = Field(default=None, max_length=40)
    licence: str = Field(min_length=2, max_length=200)
    usage_rights: str = Field(min_length=2, max_length=4000)
    licence_attestation: str | None = Field(default=None, max_length=2000)
    text_included: bool
    completeness: str
    completeness_note: str | None = Field(default=None, max_length=2000)
    requires_human_interpretation: bool = True
    controls: list[ControlIn] = Field(min_length=1, max_length=cat.MAX_CONTROLS)


class ReviewIn(BaseModel):
    status: str
    note: str = Field(min_length=10, max_length=2000)


class MappingIn(BaseModel):
    organization_id: uuid.UUID | None = None
    from_catalog_id: uuid.UUID
    from_control_id: str = Field(max_length=60)
    to_catalog_id: uuid.UUID
    to_control_id: str = Field(max_length=60)
    relation: str
    rationale: str = Field(min_length=10, max_length=4000)


class MappingOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID | None
    content_class: str
    from_catalog_id: uuid.UUID
    from_control_id: str
    to_catalog_id: uuid.UUID
    to_control_id: str
    relation: str
    rationale: str
    requires_interpretation: bool
    created_at: datetime


def _orgs(auth: Any) -> list[uuid.UUID]:
    return [
        m.organization_id
        for m in auth.memberships
        if active_role_in(auth, m.organization_id) is not None
    ]


def _manages(auth: Any, org_id: uuid.UUID) -> bool:
    role = active_role_in(auth, org_id)
    return role is not None and has_permission(role, Permission.CONTROL_LIST_MANAGE)


def _out(db: DB, c: ComplianceCatalog) -> CatalogOut:
    count = len(
        list(
            db.scalars(
                select(ComplianceCatalogControl.id).where(
                    ComplianceCatalogControl.catalog_id == c.id
                )
            )
        )
    )
    fields = {k: getattr(c, k) for k in CatalogOut.model_fields if hasattr(c, k)}
    return CatalogOut(**fields, effective_status=cat.effective_status(db, c), control_count=count)


def _load(db: DB, auth: Any, catalog_id: uuid.UUID) -> ComplianceCatalog:
    row = db.scalar(
        cat.visible(db, _orgs(auth), platform_admin=auth.user.is_platform_admin).where(
            ComplianceCatalog.id == catalog_id
        )
    )
    if row is None:
        raise not_found()
    return row


def _error(exc: cat.CatalogError) -> AppError:
    return AppError(exc.code, status.HTTP_422_UNPROCESSABLE_CONTENT)


@router.get("/compliance/catalogs", response_model=list[CatalogOut])
def list_catalogs(auth: CurrentAuth, db: DB, framework: str | None = None) -> list[CatalogOut]:
    stmt = cat.visible(db, _orgs(auth), platform_admin=auth.user.is_platform_admin)
    if framework:
        stmt = stmt.where(ComplianceCatalog.framework == framework)
    rows = db.scalars(
        stmt.order_by(
            ComplianceCatalog.framework, ComplianceCatalog.version, ComplianceCatalog.revision
        )
    )
    return [_out(db, r) for r in rows]


@router.get("/compliance/catalogs/{catalog_id}", response_model=CatalogDetail)
def get_catalog(catalog_id: uuid.UUID, auth: CurrentAuth, db: DB) -> CatalogDetail:
    row = _load(db, auth, catalog_id)
    controls = db.scalars(
        select(ComplianceCatalogControl)
        .where(ComplianceCatalogControl.catalog_id == row.id)
        .order_by(ComplianceCatalogControl.position)
    )
    events = db.scalars(
        select(ComplianceCatalogEvent)
        .where(ComplianceCatalogEvent.catalog_id == row.id)
        .order_by(ComplianceCatalogEvent.at, ComplianceCatalogEvent.id)
    )
    return CatalogDetail(
        **_out(db, row).model_dump(),
        controls=[ControlOut.model_validate(c, from_attributes=True) for c in controls],
        events=[EventOut.model_validate(e, from_attributes=True) for e in events],
    )


@router.post(
    "/organizations/{org_id}/compliance/catalogs",
    response_model=CatalogOut,
    status_code=status.HTTP_201_CREATED,
)
def import_catalog(
    org_id: uuid.UUID, body: CatalogImportIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> CatalogOut:
    if not _manages(auth, org_id):
        raise not_found()
    entry = body.model_dump()
    entry["controls"] = [{**c, "position": i} for i, c in enumerate(entry["controls"], start=1)]
    entry["source_retrieved_at"] = None
    entry["verification_note"] = "Imported by the organisation; not checked by the platform."
    entry["verification_status"] = "UNVERIFIED"
    try:
        row, created = cat.import_org_catalog(db, org_id, auth.user.id, entry)
    except (cat.CatalogError, ValueError) as exc:
        if isinstance(exc, cat.CatalogError):
            raise _error(exc) from None
        raise AppError(
            "compliance.catalog_invalid", status.HTTP_422_UNPROCESSABLE_CONTENT
        ) from None
    record_event(
        db,
        action="compliance.catalog_import",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        organization_id=org_id,
        target_type="compliance_catalog",
        target_id=row.id,
        details={
            "framework": row.framework,
            "version": row.version,
            "revision": row.revision,
            "content_class": row.content_class,
            "created": created,
        },
    )
    db.commit()
    return _out(db, row)


@router.post("/compliance/catalogs/{catalog_id}/review", response_model=CatalogOut)
def review_catalog(
    catalog_id: uuid.UUID, body: ReviewIn, auth: CurrentAuth, db: DB, ctx: Ctx
) -> CatalogOut:
    row = _load(db, auth, catalog_id)
    if row.organization_id is None:
        allowed = auth.user.is_platform_admin
    else:
        allowed = _manages(auth, row.organization_id)
    if not allowed:
        raise AppError("auth.forbidden", status.HTTP_403_FORBIDDEN)
    try:
        cat.review(db, row, auth.user.id, body.status, body.note)
    except cat.CatalogError as exc:
        raise _error(exc) from None
    except ValueError:
        raise AppError("compliance.status_unknown", status.HTTP_422_UNPROCESSABLE_CONTENT) from None
    record_event(
        db,
        action="compliance.catalog_review",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        organization_id=row.organization_id,
        target_type="compliance_catalog",
        target_id=row.id,
        details={"status": body.status},
    )
    db.commit()
    return _out(db, row)


@router.get("/compliance/mappings", response_model=list[MappingOut])
def list_mappings(
    auth: CurrentAuth, db: DB, catalog_id: uuid.UUID | None = None
) -> list[MappingOut]:
    stmt = select(ComplianceMapping)
    if not auth.user.is_platform_admin:
        stmt = stmt.where(
            ComplianceMapping.organization_id.is_(None)
            | ComplianceMapping.organization_id.in_(_orgs(auth))
        )
    if catalog_id is not None:
        stmt = stmt.where(
            (ComplianceMapping.from_catalog_id == catalog_id)
            | (ComplianceMapping.to_catalog_id == catalog_id)
        )
    rows = db.scalars(stmt.order_by(ComplianceMapping.created_at, ComplianceMapping.id))
    return [MappingOut.model_validate(r, from_attributes=True) for r in rows]


@router.post("/compliance/mappings", response_model=MappingOut, status_code=status.HTTP_201_CREATED)
def create_mapping(body: MappingIn, auth: CurrentAuth, db: DB, ctx: Ctx) -> MappingOut:
    if body.organization_id is None:
        if not auth.user.is_platform_admin:
            raise AppError("auth.forbidden", status.HTTP_403_FORBIDDEN)
    elif not _manages(auth, body.organization_id):
        raise not_found()
    src = _load(db, auth, body.from_catalog_id)
    dst = _load(db, auth, body.to_catalog_id)
    for c in (src, dst):  # a mapping stays inside what its owner may see
        if c.organization_id is not None and c.organization_id != body.organization_id:
            raise not_found()
    try:
        row = cat.add_mapping(
            db,
            organization_id=body.organization_id,
            actor=auth.user.id,
            from_catalog=src,
            from_control=body.from_control_id,
            to_catalog=dst,
            to_control=body.to_control_id,
            relation=body.relation,
            rationale=body.rationale,
            content_class=ContentClass.INTERNAL_MAPPING.value,
        )
    except cat.CatalogError as exc:
        raise _error(exc) from None
    except ValueError:
        raise AppError(
            "compliance.relation_unknown", status.HTTP_422_UNPROCESSABLE_CONTENT
        ) from None
    record_event(
        db,
        action="compliance.mapping_create",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        organization_id=body.organization_id,
        target_type="compliance_mapping",
        target_id=row.id,
        details={"relation": row.relation},
    )
    db.commit()
    return MappingOut.model_validate(row, from_attributes=True)
