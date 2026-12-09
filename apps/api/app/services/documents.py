"""Document lifecycle: quarantine → antivirus scan → clean storage (Sprint 03).

1. ``store_in_quarantine`` encrypts the upload under ``org/<client>/quarantine/...`` and
   records it with ``scan_status=pending``.
2. ``scan_document`` scans it with ClamAV:

   * ``clean``    → re-encrypted under ``org/<client>/documents/...`` with the retention
     date; only now can it be downloaded or used to approve an authorization;
   * ``infected`` → the quarantined object is deleted, the record keeps the signature
     name as evidence and the uploader and lead auditor are notified;
   * ``error``    → stays quarantined (antivirus unavailable, timeout, oversize...);
     it can be rescanned. A file is never treated as safe without a successful scan.

Every outcome is written to the audit log with the engine version.
"""

from __future__ import annotations

import logging
import uuid
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import DocumentScanStatus, NotificationKind, TeamRole
from app.core.config import get_settings
from app.core.context import RequestContext
from app.db.base import utcnow
from app.models import Audit, AuditAuthorization, AuthorizationDocument, User
from app.services import notifications
from app.services.antivirus import ScanStatus, get_scanner
from app.services.audit import record_event
from app.services.storage import StorageError, get_document_store, new_key
from app.services.uploads import ValidatedUpload

logger = logging.getLogger("cyberaudit.documents")

SCANNABLE = (DocumentScanStatus.PENDING, DocumentScanStatus.ERROR)


def store_in_quarantine(
    db: Session,
    authorization: AuditAuthorization,
    upload: ValidatedUpload,
    uploader_id: uuid.UUID,
    version: int,
) -> AuthorizationDocument:
    org = authorization.client_organization_id
    key = new_key(org, "quarantine", "authorizations", str(authorization.id))
    get_document_store().put(org, key, upload.data)
    doc = AuthorizationDocument(
        authorization_id=authorization.id,
        version=version,
        filename=upload.filename,
        content_type=upload.content_type,
        size_bytes=upload.size,
        sha256=upload.sha256,
        storage_key=key,
        uploaded_by_user_id=uploader_id,
        scan_status=DocumentScanStatus.PENDING,
    )
    db.add(doc)
    db.flush()
    return doc


def scan_document(
    db: Session, document_id: uuid.UUID, ctx: RequestContext | None = None
) -> AuthorizationDocument | None:
    doc = db.get(AuthorizationDocument, document_id, with_for_update=True)
    if doc is None or doc.scan_status not in SCANNABLE:
        return doc
    authorization = db.get(AuditAuthorization, doc.authorization_id)
    assert authorization is not None
    audit = db.get(Audit, authorization.audit_id)
    assert audit is not None
    org = authorization.client_organization_id
    store = get_document_store()
    now = utcnow()
    doc.scan_attempts = (doc.scan_attempts or 0) + 1
    try:
        data = store.get(org, doc.storage_key, sha256=doc.sha256)
    except (StorageError, OSError) as exc:
        logger.warning("Quarantined document %s unreadable: %s", doc.id, type(exc).__name__)
        result_status = ScanStatus.ERROR
        engine: str | None = None
        signature: str | None = None
        error: str | None = "storage"
    else:
        result = get_scanner().scan(data)
        result_status, engine, signature, error = (
            result.status,
            result.engine,
            result.signature,
            result.error,
        )
    doc.scan_engine = engine
    doc.scan_error = error
    if result_status == ScanStatus.CLEAN:
        retain_until = now + timedelta(days=get_settings().document_retention_days)
        dst = new_key(org, "documents", "authorizations", str(authorization.id))
        store.move(org, doc.storage_key, dst, sha256=doc.sha256, retain_until=retain_until)
        doc.storage_key = dst
        doc.retain_until = retain_until
        doc.scan_status = DocumentScanStatus.CLEAN
        doc.scanned_at = now
    elif result_status == ScanStatus.INFECTED:
        store.delete(org, doc.storage_key, retain_until=None, now=now)
        doc.scan_status = DocumentScanStatus.INFECTED
        doc.scan_signature = signature
        doc.scanned_at = now
        doc.purged_at = now
        recipients: list[User] = notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR])
        if doc.uploaded_by_user_id and (uploader := db.get(User, doc.uploaded_by_user_id)):
            recipients.append(uploader)
        notifications.notify(
            db,
            recipients,
            NotificationKind.DOCUMENT_INFECTED,
            dedupe_key=f"document_infected:{doc.id}",
            audit_id=audit.id,
            params={"reference": audit.reference, "filename": doc.filename},
            link=f"/app/audits/{audit.id}/authorizations",
        )
    else:
        doc.scan_status = DocumentScanStatus.ERROR
    record_event(
        db,
        action="document.scan",
        outcome="success" if result_status != ScanStatus.ERROR else "failure",
        ctx=ctx,
        organization_id=audit.provider_organization_id,
        target_type="authorization_document",
        target_id=doc.id,
        details={
            "audit_id": str(audit.id),
            "result": doc.scan_status.value,
            "engine": engine,
            "signature": signature,
            "error": error,
            "attempt": doc.scan_attempts,
        },
    )
    db.flush()
    return doc


def schedule_scan(db: Session, document_id: uuid.UUID, ctx: RequestContext | None) -> None:
    """Scan inline (dev/test) or hand over to the worker (production)."""
    if get_settings().av_scan_mode == "inline":
        scan_document(db, document_id, ctx)
        return
    try:
        from app.worker import scan_document_task

        scan_document_task.delay(str(document_id))
    except Exception:  # broker down: the document simply stays quarantined
        logger.exception("Could not enqueue antivirus scan for document %s", document_id)


def pending_documents(db: Session, limit: int = 100) -> list[uuid.UUID]:
    return list(
        db.scalars(
            select(AuthorizationDocument.id)
            .where(AuthorizationDocument.scan_status.in_(SCANNABLE))
            .order_by(AuthorizationDocument.uploaded_at)
            .limit(limit)
        )
    )
