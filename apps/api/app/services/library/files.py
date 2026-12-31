"""Library versions: the Sprint 03 upload pipeline for the client document library.

1. the route validates the upload (real type from the file signature, extension, PDF
   active content, size limit) and computes SHA-256;
2. :func:`store` encrypts it under ``org/<client>/quarantine/library/<document>``;
3. :func:`scan` runs ClamAV: CLEAN moves it to ``org/<client>/documents/library/...``
   with the retention date; INFECTED deletes the content (the row keeps the
   signature); ERROR stays quarantined and is rescanned. Only CLEAN is ever read.

A version row is immutable (trigger ``library_version_guard``): a new file is a new
version, and the scan result is final once CLEAN or INFECTED.
"""

from __future__ import annotations

import logging
import uuid
from datetime import timedelta

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit_domain import DocumentScanStatus, NotificationKind
from app.core.config import get_settings
from app.core.context import RequestContext
from app.core.errors import AppError
from app.core.library import label
from app.db.base import utcnow
from app.models import LibraryDocument, LibraryDocumentVersion, User
from app.services import notifications
from app.services.antivirus import ScanStatus, get_scanner
from app.services.audit import record_event
from app.services.storage import StorageError, get_document_store, new_key
from app.services.uploads import ValidatedUpload

logger = logging.getLogger("cyberaudit.library.files")

SCANNABLE = (DocumentScanStatus.PENDING, DocumentScanStatus.ERROR)


def store(
    db: Session,
    doc: LibraryDocument,
    upload: ValidatedUpload,
    uploader_id: uuid.UUID,
    *,
    note: str | None,
    declared_type: str | None,
    request_id: str | None,
) -> LibraryDocumentVersion:
    org = doc.organization_id
    # Serialise version numbers of one document.
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"libdoc:{doc.id}", 0))))
    last = db.scalar(
        select(func.max(LibraryDocumentVersion.number)).where(
            LibraryDocumentVersion.document_id == doc.id
        )
    )
    key = new_key(org, "quarantine", "library", str(doc.id))
    get_document_store().put(org, key, upload.data)
    row = LibraryDocumentVersion(
        document_id=doc.id,
        organization_id=org,
        number=(last or 0) + 1,
        filename=upload.filename,
        content_type=upload.content_type,
        size_bytes=upload.size,
        sha256=upload.sha256,
        storage_key=key,
        note=note,
        uploaded_by_user_id=uploader_id,
        provenance={
            "request_id": request_id,
            "declared_content_type": (declared_type or "")[:100] or None,
            "detected_content_type": upload.content_type,
            "pipeline": "signature+extension+pdf-active-content+clamav",
        },
        scan_status=DocumentScanStatus.PENDING,
    )
    db.add(row)
    db.flush()
    return row


def scan(
    db: Session, version_id: uuid.UUID, ctx: RequestContext | None = None
) -> LibraryDocumentVersion | None:
    row = db.get(LibraryDocumentVersion, version_id, with_for_update=True)
    if row is None or row.scan_status not in SCANNABLE:
        return row
    doc = db.get(LibraryDocument, row.document_id)
    assert doc is not None
    org = row.organization_id
    store_ = get_document_store()
    now = utcnow()
    row.scan_attempts = (row.scan_attempts or 0) + 1
    engine: str | None = None
    signature: str | None = None
    error: str | None = None
    try:
        data = store_.get(org, row.storage_key, sha256=row.sha256)
    except (StorageError, OSError) as exc:
        logger.warning("Quarantined library file %s unreadable: %s", row.id, type(exc).__name__)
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
        dst = new_key(org, "documents", "library", str(doc.id))
        store_.move(org, row.storage_key, dst, sha256=row.sha256, retain_until=retain_until)
        row.storage_key = dst
        row.retain_until = retain_until
        row.scan_status = DocumentScanStatus.CLEAN
        row.scanned_at = now
    elif result_status == ScanStatus.INFECTED:
        store_.delete(org, row.storage_key, retain_until=None, now=now)
        row.scan_status = DocumentScanStatus.INFECTED
        row.scan_signature = signature
        row.scanned_at = now
        row.purged_at = now
        if row.uploaded_by_user_id and (uploader := db.get(User, row.uploaded_by_user_id)):
            notifications.notify(
                db,
                [uploader],
                NotificationKind.DOCUMENT_INFECTED,
                dedupe_key=f"library_infected:{row.id}",
                params={"reference": label(doc.number), "filename": row.filename},
                organization_id=doc.organization_id,
                link=f"/app/documents/{doc.id}",
            )
    else:
        row.scan_status = DocumentScanStatus.ERROR
    record_event(
        db,
        action="library.scan",
        outcome="success" if result_status != ScanStatus.ERROR else "failure",
        ctx=ctx,
        organization_id=org,
        target_type="library_document_version",
        target_id=row.id,
        details={
            "document_id": str(doc.id),
            "number": row.number,
            "result": row.scan_status.value,
            "engine": engine,
            "signature": signature,
            "error": error,
            "attempt": row.scan_attempts,
        },
    )
    db.flush()
    return row


def schedule_scan(db: Session, version_id: uuid.UUID, ctx: RequestContext | None) -> None:
    if get_settings().av_scan_mode == "inline":
        scan(db, version_id, ctx)
        return
    try:
        from app.worker import library_scan_version_task

        library_scan_version_task.delay(str(version_id))
    except Exception:  # broker down: stays quarantined, picked up by the periodic rescan
        logger.exception("Could not enqueue antivirus scan for library version %s", version_id)


def pending(db: Session, limit: int = 100) -> list[uuid.UUID]:
    return list(
        db.scalars(
            select(LibraryDocumentVersion.id)
            .where(
                LibraryDocumentVersion.scan_status.in_(SCANNABLE),
                LibraryDocumentVersion.scan_attempts < 10,
            )
            .order_by(LibraryDocumentVersion.uploaded_at)
            .limit(limit)
        )
    )


def read(
    db: Session,
    version: LibraryDocumentVersion,
    *,
    actor: User,
    organization_id: uuid.UUID | None,
    ctx: RequestContext | None,
    audit_id: uuid.UUID | None = None,
) -> bytes:
    """Content of a CLEAN version, integrity checked. When it cannot be given, whatever the
    request had begun is undone and the failure is recorded for ``organization_id``, the
    organisation the person acts for."""
    try:
        return get_document_store().get(
            version.organization_id, version.storage_key, sha256=version.sha256
        )
    except StorageError as exc:
        version_id, actor_id, email = version.id, actor.id, actor.email
        db.rollback()
        record_event(
            db,
            action="document.integrity_failure",
            outcome="failure",
            ctx=ctx,
            actor_user_id=actor_id,
            actor_email=email,
            organization_id=organization_id,
            target_type="library_document_version",
            target_id=version_id,
            details={"error": type(exc).__name__}
            | ({"audit_id": str(audit_id)} if audit_id else {}),
            commit=True,
        )
        raise AppError("document.unavailable", status.HTTP_409_CONFLICT) from None
