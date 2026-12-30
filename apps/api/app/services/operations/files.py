"""Operation files: document-request evidence and message attachments (Sprint 07).

The Sprint 03 pipeline, unchanged in substance:

1. ``read_validated_upload`` (route) checks the real type from the file signature, the
   extension, PDF active content and the size limit, and computes SHA-256;
2. ``store_in_quarantine`` encrypts the file under ``org/<client>/quarantine/...``;
3. ``scan`` runs ClamAV: CLEAN files move to ``org/<client>/documents/...`` with the
   retention date; INFECTED files are deleted (the record keeps the signature); ERROR
   stays quarantined and is rescanned. Nothing is downloadable before CLEAN.

Versions: a new upload with the same file name on the same request is the next
version; earlier versions stay (``supersedes_id``). Uploading never changes a risk
score, a finding or an audit verdict: no code path here touches them.
"""

from __future__ import annotations

import logging
import uuid
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit_domain import DocumentScanStatus, NotificationKind, TeamRole
from app.core.config import get_settings
from app.core.context import RequestContext
from app.core.operations import FileOwnerKind
from app.db.base import utcnow
from app.models import Audit, OperationFile, User
from app.services import notifications
from app.services.antivirus import ScanStatus, get_scanner
from app.services.audit import record_event
from app.services.storage import StorageError, get_document_store, new_key
from app.services.uploads import ValidatedUpload

logger = logging.getLogger("cyberaudit.operations.files")

SCANNABLE = (DocumentScanStatus.PENDING, DocumentScanStatus.ERROR)
_AREA = {
    FileOwnerKind.DOCUMENT_REQUEST: "requests",
    FileOwnerKind.CONVERSATION: "messages",
    FileOwnerKind.QUESTIONNAIRE_ANSWER: "questionnaires",
    FileOwnerKind.CONTESTATION: "contestations",
    FileOwnerKind.CLIENT_FIX: "fixes",
}


def store_in_quarantine(
    db: Session,
    audit: Audit,
    owner_kind: FileOwnerKind,
    owner_id: uuid.UUID,
    upload: ValidatedUpload,
    uploader_id: uuid.UUID,
    side: str,
    *,
    description: str | None,
    declared_type: str | None,
    request_id: str | None,
) -> OperationFile:
    org = audit.client_organization_id
    # Serialise versions of one owner (two uploads of the same name at once).
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"opfile:{owner_id}", 0))))
    previous = db.scalar(
        select(OperationFile)
        .where(
            OperationFile.owner_kind == owner_kind,
            OperationFile.owner_id == owner_id,
            OperationFile.filename == upload.filename,
        )
        .order_by(OperationFile.version.desc())
        .limit(1)
    )
    key = new_key(org, "quarantine", _AREA[owner_kind], str(owner_id))
    get_document_store().put(org, key, upload.data)
    row = OperationFile(
        audit_id=audit.id,
        client_organization_id=org,
        owner_kind=owner_kind,
        owner_id=owner_id,
        filename=upload.filename,
        version=(previous.version + 1) if previous else 1,
        supersedes_id=previous.id if previous else None,
        content_type=upload.content_type,
        size_bytes=upload.size,
        sha256=upload.sha256,
        storage_key=key,
        description=description,
        uploaded_by_user_id=uploader_id,
        uploaded_side=side,
        provenance={
            "request_id": request_id,
            "declared_content_type": (declared_type or "")[:100] or None,
            "detected_content_type": upload.content_type,
            "uploaded_side": side,
            "pipeline": "signature+extension+pdf-active-content+clamav",
        },
        scan_status=DocumentScanStatus.PENDING,
    )
    db.add(row)
    db.flush()
    return row


def scan(
    db: Session, file_id: uuid.UUID, ctx: RequestContext | None = None
) -> OperationFile | None:
    row = db.get(OperationFile, file_id, with_for_update=True)
    if row is None or row.scan_status not in SCANNABLE:
        return row
    audit = db.get(Audit, row.audit_id)
    assert audit is not None
    org = row.client_organization_id
    store = get_document_store()
    now = utcnow()
    row.scan_attempts = (row.scan_attempts or 0) + 1
    engine: str | None = None
    signature: str | None = None
    error: str | None = None
    try:
        data = store.get(org, row.storage_key, sha256=row.sha256)
    except (StorageError, OSError) as exc:
        logger.warning("Quarantined file %s unreadable: %s", row.id, type(exc).__name__)
        result_status, error = ScanStatus.ERROR, "storage"
    else:
        result = get_scanner().scan(data)
        result_status, engine, signature, error = (
            result.status,
            result.engine,
            result.signature,
            result.error,
        )
    row.scan_engine = engine
    row.scan_error = error
    if result_status == ScanStatus.CLEAN:
        retain_until = now + timedelta(days=get_settings().document_retention_days)
        dst = new_key(org, "documents", _AREA[row.owner_kind], str(row.owner_id))
        store.move(org, row.storage_key, dst, sha256=row.sha256, retain_until=retain_until)
        row.storage_key = dst
        row.retain_until = retain_until
        row.scan_status = DocumentScanStatus.CLEAN
        row.scanned_at = now
    elif result_status == ScanStatus.INFECTED:
        store.delete(org, row.storage_key, retain_until=None, now=now)
        row.scan_status = DocumentScanStatus.INFECTED
        row.scan_signature = signature
        row.scanned_at = now
        row.purged_at = now
        link = f"/app/audits/{audit.id}/operations"
        recipients: list[User] = notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR])
        if row.owner_kind == FileOwnerKind.CLIENT_FIX:
            link = f"/app/audits/{audit.id}/technical/earlier"
            if row.uploaded_side == "client":  # between audits: no team is involved
                link, recipients = f"/app/client-fixes/{row.owner_id}", []
        if row.uploaded_by_user_id and (uploader := db.get(User, row.uploaded_by_user_id)):
            recipients.append(uploader)
        notifications.notify(
            db,
            recipients,
            NotificationKind.DOCUMENT_INFECTED,
            dedupe_key=f"document_infected:{row.id}",
            audit_id=audit.id,
            params={"reference": audit.reference, "filename": row.filename},
            link=link,
        )
    else:
        row.scan_status = DocumentScanStatus.ERROR
    record_event(
        db,
        action="document.scan",
        outcome="success" if result_status != ScanStatus.ERROR else "failure",
        ctx=ctx,
        # For whoever gave the file: a firm's file may belong to an internal conversation.
        organization_id=org if row.uploaded_side == "client" else audit.provider_organization_id,
        target_type="operation_file",
        target_id=row.id,
        details={
            "audit_id": str(audit.id),
            "owner_kind": row.owner_kind.value,
            "owner_id": str(row.owner_id),
            "result": row.scan_status.value,
            "engine": engine,
            "signature": signature,
            "error": error,
            "attempt": row.scan_attempts,
        },
    )
    db.flush()
    return row


def schedule_scan(db: Session, file_id: uuid.UUID, ctx: RequestContext | None) -> None:
    if get_settings().av_scan_mode == "inline":
        scan(db, file_id, ctx)
        return
    try:
        from app.worker import operation_scan_file_task

        operation_scan_file_task.delay(str(file_id))
    except Exception:  # broker down: stays quarantined, picked up by the periodic rescan
        logger.exception("Could not enqueue antivirus scan for file %s", file_id)


def pending(db: Session, limit: int = 100) -> list[uuid.UUID]:
    return list(
        db.scalars(
            select(OperationFile.id)
            .where(OperationFile.scan_status.in_(SCANNABLE), OperationFile.scan_attempts < 10)
            .order_by(OperationFile.uploaded_at)
            .limit(limit)
        )
    )


def owned(
    db: Session, audit_id: uuid.UUID, owner_kind: FileOwnerKind, owner_id: uuid.UUID
) -> list[OperationFile]:
    return list(
        db.scalars(
            select(OperationFile)
            .where(
                OperationFile.audit_id == audit_id,
                OperationFile.owner_kind == owner_kind,
                OperationFile.owner_id == owner_id,
            )
            .order_by(OperationFile.uploaded_at, OperationFile.filename, OperationFile.version)
        )
    )
