"""Documented authorization (rules of engagement) for an audit.

The provider records the authorization (client signatory, provider responsible,
validity period, authorized assets, operational restrictions) and uploads the signed
document; documents are versioned and never overwritten. An authorized member of the
*client* organisation then approves it. Approved authorizations cannot be edited —
a change requires a new authorization. Either party may revoke an authorization.

Sprint 03: uploads are encrypted into quarantine and scanned by the antivirus; only
documents with ``scan_status=clean`` can be downloaded or count for approval. The
provider can explicitly *submit* a draft for approval, which notifies the client's
approvers.
"""

from __future__ import annotations

import uuid
from urllib.parse import quote

from fastapi import APIRouter, File, UploadFile, status
from fastapi.responses import Response
from sqlalchemy import func, select

from app.api.deps import DB, Ctx, CurrentAuth
from app.api.ratelimit import DownloadLimit, SensitiveLimit, UploadLimit, WriteLimit
from app.core.audit_domain import (
    AuthorizationStatus,
    DocumentScanStatus,
    NotificationKind,
    ScopeStatus,
    TeamRole,
)
from app.core.errors import AppError, not_found
from app.core.rbac import Permission
from app.core.retention import disposed_at
from app.db.base import utcnow
from app.models import (
    Asset,
    AuditAuthorization,
    AuditScopeVersion,
    AuthorizationAsset,
    AuthorizationDocument,
)
from app.schemas.audits import (
    AssetRef,
    AuthorizationCreate,
    AuthorizationFields,
    AuthorizationOut,
    AuthorizationRevoke,
    DocumentOut,
)
from app.services import audits as svc
from app.services import documents, notifications, testing_gate
from app.services.audit import record_event
from app.services.engagement_access import AuditAccess, load_audit_access
from app.services.storage import StorageAccessDeniedError, StorageError, get_document_store
from app.services.uploads import read_validated_upload

router = APIRouter(
    prefix="/audits/{audit_id}/authorizations",
    tags=["audit authorizations"],
    dependencies=[WriteLimit],
)


def _serialize(db: DB, items: list[AuditAuthorization]) -> list[AuthorizationOut]:
    user_ids = [
        uid
        for a in items
        for uid in (
            a.provider_responsible_user_id,
            a.created_by_user_id,
            a.approved_by_user_id,
            a.revoked_by_user_id,
            a.submitted_by_user_id,
            *(d.uploaded_by_user_id for d in a.documents),
        )
    ]
    refs = svc.user_refs(db, user_ids)
    asset_ids = [link.asset_id for a in items for link in a.asset_links]
    assets = (
        {x.id: x for x in db.scalars(select(Asset).where(Asset.id.in_(asset_ids)))}
        if asset_ids
        else {}
    )
    scope_numbers: dict[uuid.UUID, int] = {}
    if items:
        rows = db.execute(
            select(AuditScopeVersion.id, AuditScopeVersion.version).where(
                AuditScopeVersion.id.in_([a.scope_version_id for a in items])
            )
        ).all()
        scope_numbers = {sid: num for sid, num in rows}
    today = testing_gate.today()

    def ref(uid: uuid.UUID | None):  # type: ignore[no-untyped-def]
        return refs.get(uid) if uid else None

    return [
        AuthorizationOut(
            id=a.id,
            version=a.version,
            status=a.status,
            effective_status=testing_gate.effective_status(a, today),
            scope_version_id=a.scope_version_id,
            scope_version=scope_numbers.get(a.scope_version_id, 0),
            client_signatory_name=a.client_signatory_name,
            client_signatory_title=a.client_signatory_title,
            client_signatory_email=a.client_signatory_email,
            provider_responsible=refs[a.provider_responsible_user_id],
            issued_on=a.issued_on,
            valid_from=a.valid_from,
            valid_until=a.valid_until,
            operational_restrictions=a.operational_restrictions,
            notes=a.notes,
            assets=[
                AssetRef(
                    id=assets[link.asset_id].id,
                    name=assets[link.asset_id].name,
                    asset_type=assets[link.asset_id].asset_type.value,
                    ip_address=assets[link.asset_id].ip_address,
                    hostname=assets[link.asset_id].hostname,
                )
                for link in a.asset_links
                if link.asset_id in assets
            ],
            documents=[
                DocumentOut(
                    id=d.id,
                    version=d.version,
                    filename=d.filename,
                    content_type=d.content_type,
                    size_bytes=d.size_bytes,
                    sha256=d.sha256,
                    uploaded_by=ref(d.uploaded_by_user_id),
                    uploaded_at=d.uploaded_at,
                    scan_status=d.scan_status,
                    scanned_at=d.scanned_at,
                    scan_engine=d.scan_engine,
                    scan_signature=d.scan_signature,
                    disposed_at=disposed_at(d),
                )
                for d in sorted(a.documents, key=lambda d: d.version, reverse=True)
            ],
            created_by=ref(a.created_by_user_id),
            submitted_by=ref(a.submitted_by_user_id),
            submitted_at=a.submitted_at,
            approved_by=ref(a.approved_by_user_id),
            approved_at=a.approved_at,
            revoked_by=ref(a.revoked_by_user_id),
            revoked_at=a.revoked_at,
            revocation_reason=a.revocation_reason,
            created_at=a.created_at,
        )
        for a in items
    ]


def _get(db: DB, access: AuditAccess, authorization_id: uuid.UUID) -> AuditAuthorization:
    a = db.scalar(
        select(AuditAuthorization).where(
            AuditAuthorization.id == authorization_id,
            AuditAuthorization.audit_id == access.audit.id,
        )
    )
    if a is None:
        raise not_found()
    return a


def _set_assets(
    db: DB, access: AuditAccess, auth_row: AuditAuthorization, asset_ids: list[uuid.UUID]
) -> None:
    wanted = list(dict.fromkeys(asset_ids))
    client_id = access.audit.client_organization_id
    found = (
        set(
            db.scalars(
                select(Asset.id).where(Asset.id.in_(wanted), Asset.organization_id == client_id)
            )
        )
        if wanted
        else set()
    )
    if len(found) != len(wanted):
        # Never reveal whether a foreign asset id exists.
        raise AppError("authorization.invalid_assets", status.HTTP_422_UNPROCESSABLE_CONTENT)
    auth_row.asset_links = [
        AuthorizationAsset(asset_id=aid, client_organization_id=client_id) for aid in wanted
    ]


@router.get("", response_model=list[AuthorizationOut])
def list_authorizations(audit_id: uuid.UUID, auth: CurrentAuth, db: DB) -> list[AuthorizationOut]:
    access = load_audit_access(db, auth, audit_id)
    return _serialize(db, svc.authorizations_of(db, access.audit.id))


@router.post("", response_model=AuthorizationOut, status_code=status.HTTP_201_CREATED)
def create_authorization(
    audit_id: uuid.UUID, body: AuthorizationCreate, auth: CurrentAuth, db: DB, ctx: Ctx
) -> AuthorizationOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.AUTHORIZATION_MANAGE, db, ctx)
    audit = access.audit
    svc.ensure_not_terminal(audit)
    if body.scope_version_id is not None:
        scope = db.scalar(
            select(AuditScopeVersion).where(
                AuditScopeVersion.id == body.scope_version_id,
                AuditScopeVersion.audit_id == audit.id,
            )
        )
    else:
        scope = testing_gate.approved_scope(db, audit.id)
    if scope is None or scope.status != ScopeStatus.APPROVED:
        raise AppError("authorization.scope_not_approved", status.HTTP_409_CONFLICT)
    svc.ensure_provider_auditor(
        db, audit.provider_organization_id, body.provider_responsible_user_id
    )
    number = (
        db.scalar(
            select(func.max(AuditAuthorization.version)).where(
                AuditAuthorization.audit_id == audit.id
            )
        )
        or 0
    ) + 1
    row = AuditAuthorization(
        audit_id=audit.id,
        client_organization_id=audit.client_organization_id,
        version=number,
        status=AuthorizationStatus.DRAFT,
        scope_version_id=scope.id,
        client_signatory_name=body.client_signatory_name,
        client_signatory_title=body.client_signatory_title,
        client_signatory_email=str(body.client_signatory_email)
        if body.client_signatory_email
        else None,
        provider_responsible_user_id=body.provider_responsible_user_id,
        issued_on=body.issued_on,
        valid_from=body.valid_from,
        valid_until=body.valid_until,
        operational_restrictions=body.operational_restrictions,
        notes=body.notes,
        created_by_user_id=auth.user.id,
    )
    db.add(row)
    db.flush()
    _set_assets(db, access, row, body.asset_ids or [])
    db.flush()
    svc.log_audit_event(
        db,
        access,
        "authorization.create",
        ctx,
        target_type="authorization",
        target_id=row.id,
        details={
            "version": number,
            "scope_version": scope.version,
            "valid_from": str(row.valid_from),
            "valid_until": str(row.valid_until),
            "asset_count": len(row.asset_links),
        },
    )
    db.commit()
    db.refresh(row)
    return _serialize(db, [row])[0]


@router.patch("/{authorization_id}", response_model=AuthorizationOut)
def update_authorization(
    audit_id: uuid.UUID,
    authorization_id: uuid.UUID,
    body: AuthorizationFields,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> AuthorizationOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.AUTHORIZATION_MANAGE, db, ctx)
    svc.ensure_not_terminal(access.audit)
    row = _get(db, access, authorization_id)
    if row.status != AuthorizationStatus.DRAFT:
        raise AppError("authorization.not_editable", status.HTTP_409_CONFLICT)
    data = body.model_dump(exclude_unset=True)
    for required in (
        "client_signatory_name",
        "provider_responsible_user_id",
        "issued_on",
        "valid_from",
        "valid_until",
    ):
        if required in data and data[required] is None:
            raise AppError("validation.field_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if "provider_responsible_user_id" in data:
        svc.ensure_provider_auditor(
            db, access.audit.provider_organization_id, data["provider_responsible_user_id"]
        )
    asset_ids = data.pop("asset_ids", None)
    changed = []
    for key, value in data.items():
        value = str(value) if key == "client_signatory_email" and value else value
        if getattr(row, key) != value:
            setattr(row, key, value)
            changed.append(key)
    if row.valid_until < row.valid_from or row.issued_on > row.valid_until:
        raise AppError("validation.end_before_start", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if asset_ids is not None:
        _set_assets(db, access, row, asset_ids)
        changed.append("asset_ids")
    if changed:
        svc.log_audit_event(
            db,
            access,
            "authorization.update",
            ctx,
            target_type="authorization",
            target_id=row.id,
            details={"version": row.version, "fields": changed},
        )
        db.commit()
        db.refresh(row)
    return _serialize(db, [row])[0]


def _notify_audit_parties(
    db: DB,
    access: AuditAccess,
    row: AuditAuthorization,
    kind: NotificationKind,
    *,
    client_permission: Permission | None,
    team_roles: list[TeamRole] | None,
    operation: str,
) -> None:
    audit = access.audit
    recipients = list(notifications.team_users(db, audit.id, team_roles)) if team_roles else []
    if client_permission is not None:
        recipients += notifications.org_users_with(
            db, audit.client_organization_id, client_permission
        )
    notifications.notify(
        db,
        recipients,
        kind,
        dedupe_key=f"{kind.value}:{row.id}:{operation}",
        audit_id=audit.id,
        params={"reference": audit.reference, "version": row.version},
        link=f"/app/audits/{audit.id}/authorizations",
        actor_id=access.auth.user.id,
    )


@router.post("/{authorization_id}/submit", response_model=AuthorizationOut)
def submit_authorization(
    audit_id: uuid.UUID, authorization_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> AuthorizationOut:
    """Ask the client's approvers to review a complete draft (idempotent)."""
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.AUTHORIZATION_MANAGE, db, ctx)
    svc.ensure_not_terminal(access.audit)
    row = _get(db, access, authorization_id)
    if row.status != AuthorizationStatus.DRAFT:
        raise AppError("authorization.not_editable", status.HTTP_409_CONFLICT)
    if not any(
        d.scan_status == DocumentScanStatus.CLEAN and d.purged_at is None for d in row.documents
    ):
        raise AppError("authorization.document_required", status.HTTP_409_CONFLICT)
    if not row.asset_links:
        raise AppError("authorization.assets_required", status.HTTP_409_CONFLICT)
    if row.submitted_at is None:
        row.submitted_at = utcnow()
        row.submitted_by_user_id = auth.user.id
        svc.log_audit_event(
            db,
            access,
            "authorization.submit",
            ctx,
            target_type="authorization",
            target_id=row.id,
            details={"version": row.version},
        )
        _notify_audit_parties(
            db,
            access,
            row,
            NotificationKind.AUTHORIZATION_SUBMITTED,
            client_permission=Permission.AUTHORIZATION_APPROVE,
            team_roles=None,
            operation="submit",
        )
        db.commit()
        db.refresh(row)
    return _serialize(db, [row])[0]


@router.post(
    "/{authorization_id}/documents",
    response_model=AuthorizationOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[UploadLimit],
)
async def upload_document(
    audit_id: uuid.UUID,
    authorization_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
    file: UploadFile = File(...),
) -> AuthorizationOut:
    access = load_audit_access(db, auth, audit_id)
    # The provider records the authorization; the client's approver may also supply
    # the signed letter.
    if not (
        access.can(Permission.AUTHORIZATION_MANAGE) or access.can(Permission.AUTHORIZATION_APPROVE)
    ):
        access.require(Permission.AUTHORIZATION_MANAGE, db, ctx)
    svc.ensure_not_terminal(access.audit)
    row = _get(db, access, authorization_id)
    if row.status != AuthorizationStatus.DRAFT:
        raise AppError("authorization.not_editable", status.HTTP_409_CONFLICT)
    upload = await read_validated_upload(file)
    number = max((d.version for d in row.documents), default=0) + 1
    # Encrypted into quarantine; usable only after a successful antivirus scan.
    doc = documents.store_in_quarantine(db, row, upload, auth.user.id, number)
    svc.log_audit_event(
        db,
        access,
        "authorization.document_upload",
        ctx,
        target_type="authorization_document",
        target_id=doc.id,
        details={
            "authorization_version": row.version,
            "document_version": number,
            "filename": upload.filename,
            "sha256": upload.sha256,
            "size_bytes": upload.size,
            "scan_status": doc.scan_status.value,
        },
    )
    db.commit()
    documents.schedule_scan(db, doc.id, ctx)
    db.commit()
    db.refresh(row)
    return _serialize(db, [row])[0]


def _document(row: AuditAuthorization, document_id: uuid.UUID) -> AuthorizationDocument:
    doc = next((d for d in row.documents if d.id == document_id), None)
    if doc is None:
        raise not_found()
    return doc


@router.post(
    "/{authorization_id}/documents/{document_id}/scan",
    response_model=AuthorizationOut,
    dependencies=[SensitiveLimit],
)
def rescan_document(
    audit_id: uuid.UUID,
    authorization_id: uuid.UUID,
    document_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> AuthorizationOut:
    """Retry the antivirus scan of a document still in quarantine (pending/error)."""
    access = load_audit_access(db, auth, audit_id)
    if not (
        access.can(Permission.AUTHORIZATION_MANAGE) or access.can(Permission.AUTHORIZATION_APPROVE)
    ):
        access.require(Permission.AUTHORIZATION_MANAGE, db, ctx)
    row = _get(db, access, authorization_id)
    doc = _document(row, document_id)
    if doc.scan_status not in documents.SCANNABLE:
        raise AppError("document.not_in_quarantine", status.HTTP_409_CONFLICT)
    documents.scan_document(db, doc.id, ctx)
    db.commit()
    db.refresh(row)
    return _serialize(db, [row])[0]


@router.get("/{authorization_id}/documents/{document_id}/download", dependencies=[DownloadLimit])
def download_document(
    audit_id: uuid.UUID,
    authorization_id: uuid.UUID,
    document_id: uuid.UUID,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> Response:
    access = load_audit_access(db, auth, audit_id)
    row = _get(db, access, authorization_id)
    doc = _document(row, document_id)
    if doc.scan_status == DocumentScanStatus.INFECTED:
        raise AppError("document.infected", status.HTTP_410_GONE)
    if doc.purged_at is not None:
        raise AppError("document.disposed", status.HTTP_410_GONE)
    if doc.scan_status != DocumentScanStatus.CLEAN:
        # Never served before a successful antivirus scan.
        svc.log_audit_event(
            db,
            access,
            "authorization.document_download",
            ctx,
            outcome="denied",
            target_type="authorization_document",
            target_id=doc.id,
            details={"document_version": doc.version, "scan_status": doc.scan_status.value},
        )
        db.commit()
        raise AppError("document.scan_pending", status.HTTP_409_CONFLICT)
    try:
        data = get_document_store().get(
            row.client_organization_id, doc.storage_key, sha256=doc.sha256
        )
    except (StorageAccessDeniedError, StorageError) as exc:
        record_event(
            db,
            action="document.integrity_failure",
            outcome="failure",
            ctx=ctx,
            actor_user_id=auth.user.id,
            actor_email=auth.user.email,
            organization_id=access.acting_organization_id,
            target_type="authorization_document",
            target_id=doc.id,
            details={"audit_id": str(access.audit.id), "error": type(exc).__name__},
            commit=True,
        )
        raise AppError("document.unavailable", status.HTTP_409_CONFLICT) from None
    svc.log_audit_event(
        db,
        access,
        "authorization.document_download",
        ctx,
        target_type="authorization_document",
        target_id=doc.id,
        details={"document_version": doc.version},
    )
    db.commit()
    return Response(
        content=data,
        media_type=doc.content_type,
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(doc.filename)}",
            "Content-Security-Policy": "sandbox; default-src 'none'",
            "Cache-Control": "no-store",
        },
    )


@router.post("/{authorization_id}/approve", response_model=AuthorizationOut)
def approve_authorization(
    audit_id: uuid.UUID, authorization_id: uuid.UUID, auth: CurrentAuth, db: DB, ctx: Ctx
) -> AuthorizationOut:
    access = load_audit_access(db, auth, audit_id)
    access.require(Permission.AUTHORIZATION_APPROVE, db, ctx)
    svc.ensure_not_terminal(access.audit)
    row = _get(db, access, authorization_id)
    if row.status != AuthorizationStatus.DRAFT:
        raise AppError("authorization.not_editable", status.HTTP_409_CONFLICT)
    if row.created_by_user_id == auth.user.id:
        svc.log_audit_event(
            db,
            access,
            "authorization.approve",
            ctx,
            outcome="denied",
            target_type="authorization",
            target_id=row.id,
            details={"error": "self_approval"},
        )
        db.commit()
        raise AppError("approval.self_approval", status.HTTP_403_FORBIDDEN)
    problems: list[str] = []
    if not any(
        d.scan_status == DocumentScanStatus.CLEAN and d.purged_at is None for d in row.documents
    ):
        # Only documents that passed the antivirus scan count as evidence.
        problems.append("authorization.document_required")
    if not row.asset_links:
        problems.append("authorization.assets_required")
    scope = db.get(AuditScopeVersion, row.scope_version_id)
    if scope is None or scope.status != ScopeStatus.APPROVED:
        problems.append("authorization.scope_not_approved")
    if row.valid_until < testing_gate.today():
        problems.append("authorization.already_expired")
    if problems:
        raise AppError(problems[0], status.HTTP_409_CONFLICT)
    row.status = AuthorizationStatus.APPROVED
    row.approved_by_user_id = auth.user.id
    row.approved_at = utcnow()
    svc.log_audit_event(
        db,
        access,
        "authorization.approve",
        ctx,
        target_type="authorization",
        target_id=row.id,
        details={"version": row.version, "valid_until": str(row.valid_until)},
    )
    _notify_audit_parties(
        db,
        access,
        row,
        NotificationKind.AUTHORIZATION_APPROVED,
        client_permission=None,
        team_roles=[TeamRole.LEAD_AUDITOR],
        operation="approve",
    )
    db.commit()
    db.refresh(row)
    return _serialize(db, [row])[0]


@router.post("/{authorization_id}/revoke", response_model=AuthorizationOut)
def revoke_authorization(
    audit_id: uuid.UUID,
    authorization_id: uuid.UUID,
    body: AuthorizationRevoke,
    auth: CurrentAuth,
    db: DB,
    ctx: Ctx,
) -> AuthorizationOut:
    access = load_audit_access(db, auth, audit_id)
    if not (
        access.can(Permission.AUTHORIZATION_MANAGE) or access.can(Permission.AUTHORIZATION_APPROVE)
    ):
        access.require(Permission.AUTHORIZATION_MANAGE, db, ctx)
    row = _get(db, access, authorization_id)
    if row.status == AuthorizationStatus.REVOKED:
        raise AppError("authorization.not_editable", status.HTTP_409_CONFLICT)
    row.status = AuthorizationStatus.REVOKED
    row.revoked_by_user_id = auth.user.id
    row.revoked_at = utcnow()
    row.revocation_reason = body.reason
    svc.log_audit_event(
        db,
        access,
        "authorization.revoke",
        ctx,
        target_type="authorization",
        target_id=row.id,
        details={"version": row.version, "reason": body.reason},
    )
    _notify_audit_parties(
        db,
        access,
        row,
        NotificationKind.AUTHORIZATION_REVOKED,
        client_permission=Permission.AUTHORIZATION_APPROVE,
        team_roles=list(TeamRole),
        operation="revoke",
    )
    db.commit()
    db.refresh(row)
    return _serialize(db, [row])[0]
