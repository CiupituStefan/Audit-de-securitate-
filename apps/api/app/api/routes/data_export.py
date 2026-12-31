"""A client's copy of its own data (Sprint 18).

``/organizations/{org_id}/data-export``: ``client_data:export``, client administrators only.
The audit firm and a platform administrator without a client membership can neither ask,
follow nor download. Asking needs the password and a new authenticator code
(``services/stepup.py``). Downloads are authenticated requests, recorded one by one; there
is no link that works outside a session.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import DB, Ctx, TenantContext
from app.api.ratelimit import DownloadLimit, SensitiveLimit, WriteLimit
from app.api.routes.retention import _guard
from app.core.config import get_settings
from app.core.data_export import ExportEventKind, ExportStatus
from app.core.errors import AppError, not_found
from app.core.rbac import OrganizationKind, Permission
from app.db.base import utcnow
from app.models import DataExport, DataExportEvent
from app.schemas.data_export import (
    DataExportsOut,
    ExportEventOut,
    ExportOut,
    ExportPartOut,
    ExportRequestIn,
)
from app.services import audits as audit_svc
from app.services import offboarding, stepup
from app.services.audit import record_event
from app.services.export import jobs
from app.services.storage import StorageError

router = APIRouter(
    prefix="/organizations/{org_id}/data-export", tags=["data export"], dependencies=[WriteLimit]
)
HISTORY = 20

Exporter = Annotated[
    TenantContext, Depends(_guard(OrganizationKind.CLIENT, Permission.CLIENT_DATA_EXPORT))
]


def _record(
    db: Session,
    tenant: TenantContext,
    ctx: Ctx,
    action: str,
    export_id: uuid.UUID | None,
    outcome: Any = "success",
    **details: Any,
) -> None:
    record_event(
        db,
        action=f"data_export.{action}",
        outcome=outcome,
        ctx=ctx,
        actor_user_id=tenant.auth.user.id,
        actor_email=tenant.auth.user.email,
        organization_id=tenant.organization.id,
        target_type="data_export",
        target_id=export_id,
        details=details,
    )


def _out(db: Session, exports: list[DataExport]) -> list[ExportOut]:
    events: dict[uuid.UUID, list[DataExportEvent]] = {}
    for e in db.scalars(
        select(DataExportEvent)
        .where(DataExportEvent.export_id.in_([x.id for x in exports]))
        .order_by(DataExportEvent.occurred_at, DataExportEvent.id)
    ):
        events.setdefault(e.export_id, []).append(e)
    people = {x.requested_by_user_id for x in exports}
    people |= {e.actor_user_id for row in events.values() for e in row if e.actor_user_id}
    refs = audit_svc.user_refs(db, list(people))
    now = utcnow()
    out = []
    for x in exports:
        state = ExportStatus(x.status)
        if state == ExportStatus.READY and x.expires_at is not None and x.expires_at <= now:
            state = ExportStatus.EXPIRED  # refused already; the job records it within a minute
        figures = x.summary or {}
        files = figures.get("files", {})
        sections = figures.get("sections")
        out.append(
            ExportOut(
                id=x.id,
                status=state,
                lang=x.lang,
                progress=x.progress,
                requested_at=x.requested_at,
                requested_by=refs.get(x.requested_by_user_id),
                snapshot_at=x.snapshot_at,
                ready_at=x.ready_at,
                expires_at=x.expires_at,
                ended_at=x.ended_at,
                error_code=x.error_code if state == ExportStatus.FAILED else None,
                size_bytes=x.size_bytes,
                records=sum(sections.values()) if sections is not None else None,
                files_included=files.get("included", 0) if sections is not None else None,
                files_left_out=(
                    sum(n for k, n in files.items() if k != "included")
                    if sections is not None
                    else None
                ),
                parts=[
                    ExportPartOut(number=p.number, size_bytes=p.size_bytes, sha256=p.sha256)
                    for p in (jobs.kept_parts(db, x) if state == ExportStatus.READY else [])
                ],
                events=[
                    ExportEventOut(
                        kind=ExportEventKind(e.kind),
                        occurred_at=e.occurred_at,
                        actor=refs.get(e.actor_user_id) if e.actor_user_id else None,
                        part=e.details.get("part"),
                    )
                    for e in events.get(x.id, [])
                ],
            )
        )
    return out


def _load(db: Session, tenant: TenantContext, export_id: uuid.UUID) -> DataExport:
    export = db.scalar(
        select(DataExport).where(
            DataExport.id == export_id, DataExport.organization_id == tenant.organization.id
        )
    )
    if export is None:
        raise not_found()
    return export


@router.get("", response_model=DataExportsOut)
def list_exports(tenant: Exporter, db: DB) -> DataExportsOut:
    exports = db.scalars(
        select(DataExport)
        .where(DataExport.organization_id == tenant.organization.id)
        .order_by(DataExport.requested_at.desc(), DataExport.id)
        .limit(HISTORY)
    ).all()
    plan = offboarding.planned(db, tenant.organization.id)
    return DataExportsOut(
        exports=_out(db, list(exports)),
        kept_days=get_settings().data_export_ttl_days,
        access_ends_on=plan.planned_on if plan else None,
    )


@router.post(
    "",
    response_model=ExportOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[SensitiveLimit],
)
def ask(body: ExportRequestIn, tenant: Exporter, db: DB, ctx: Ctx) -> ExportOut:
    jobs.check_can_ask(db, tenant.organization.id)
    stepup.confirm_identity(
        db,
        tenant.auth,
        ctx,
        body,
        action="data_export",
        organization_id=tenant.organization.id,
    )
    export = jobs.request(db, tenant.organization, tenant.auth.user, body.lang)
    _record(db, tenant, ctx, "requested", export.id, lang=body.lang)
    db.commit()
    jobs.dispatch(export.id, db)
    db.refresh(export)
    return _out(db, [export])[0]


@router.get("/{export_id}/parts/{number}", dependencies=[DownloadLimit])
def download(export_id: uuid.UUID, number: int, tenant: Exporter, db: DB, ctx: Ctx) -> Response:
    export = _load(db, tenant, export_id)
    try:
        data, digest = jobs.download(db, export.id, number, tenant.auth.user)
    except AppError as exc:
        _record(db, tenant, ctx, "downloaded", export.id, "denied", part=number, error=exc.code)
        db.commit()
        raise
    except StorageError as exc:
        _record(
            db,
            tenant,
            ctx,
            "downloaded",
            export.id,
            "failure",
            part=number,
            error=type(exc).__name__,
        )
        db.commit()
        raise AppError("document.unavailable", status.HTTP_409_CONFLICT) from None
    _record(db, tenant, ctx, "downloaded", export.id, part=number, sha256=digest)
    name = f"{tenant.organization.slug}-{export.snapshot_at:%Y-%m-%d}-{number}.zip"
    db.commit()
    return Response(
        content=data,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{name}"',
            "Content-Security-Policy": "sandbox; default-src 'none'",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Content-SHA256": digest,
        },
    )


@router.delete("/{export_id}", response_model=ExportOut)
def delete(export_id: uuid.UUID, tenant: Exporter, db: DB, ctx: Ctx) -> ExportOut:
    export = _load(db, tenant, export_id)
    jobs.delete(db, export, tenant.auth.user)
    _record(db, tenant, ctx, "deleted", export.id)
    db.commit()
    jobs.erase(db, export.id)
    db.refresh(export)
    return _out(db, [export])[0]
