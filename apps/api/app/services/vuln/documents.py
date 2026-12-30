"""Remediation evidence documents: the Sprint 03 pipeline (encrypted quarantine ->
ClamAV -> clean storage) applied to vulnerability matches. Only CLEAN documents can be
downloaded or cited by a retest; infected files are deleted and the record kept."""

from __future__ import annotations

import logging
import uuid
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import DocumentScanStatus, NotificationKind, TeamRole
from app.core.config import get_settings
from app.core.context import RequestContext
from app.core.vuln import CLIENT_VISIBLE
from app.db.base import utcnow
from app.models import Audit, User
from app.models.vulnerability import VulnerabilityDocument, VulnerabilityMatch
from app.services import notifications
from app.services.antivirus import ScanStatus, get_scanner
from app.services.audit import record_event
from app.services.storage import StorageError, get_document_store, new_key
from app.services.uploads import ValidatedUpload

logger = logging.getLogger("cyberaudit.vuln.documents")

SCANNABLE = (DocumentScanStatus.PENDING, DocumentScanStatus.ERROR)


def store_in_quarantine(
    db: Session,
    match: VulnerabilityMatch,
    upload: ValidatedUpload,
    uploader_id: uuid.UUID,
    side: str,
    description: str | None,
) -> VulnerabilityDocument:
    org = match.organization_id
    key = new_key(org, "quarantine", "vulnerabilities", str(match.id))
    get_document_store().put(org, key, upload.data)
    doc = VulnerabilityDocument(
        organization_id=org,
        match_id=match.id,
        filename=upload.filename,
        content_type=upload.content_type,
        size_bytes=upload.size,
        sha256=upload.sha256,
        storage_key=key,
        description=description,
        uploaded_by_user_id=uploader_id,
        uploaded_side=side,
        scan_status=DocumentScanStatus.PENDING,
    )
    db.add(doc)
    db.flush()
    return doc


def scan(
    db: Session, document_id: uuid.UUID, ctx: RequestContext | None = None
) -> VulnerabilityDocument | None:
    doc = db.get(VulnerabilityDocument, document_id, with_for_update=True)
    if doc is None or doc.scan_status not in SCANNABLE:
        return doc
    match = db.get(VulnerabilityMatch, doc.match_id)
    assert match is not None
    audit = db.get(Audit, match.audit_id)
    assert audit is not None
    org = doc.organization_id
    store = get_document_store()
    now = utcnow()
    doc.scan_attempts = (doc.scan_attempts or 0) + 1
    engine: str | None = None
    signature: str | None = None
    error: str | None = None
    try:
        data = store.get(org, doc.storage_key, sha256=doc.sha256)
    except (StorageError, OSError) as exc:
        logger.warning("Quarantined document %s unreadable: %s", doc.id, type(exc).__name__)
        result_status, error = ScanStatus.ERROR, "storage"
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
        dst = new_key(org, "documents", "vulnerabilities", str(match.id))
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
            link=f"/app/audits/{audit.id}/vulnerabilities/{match.id}",
        )
    else:
        doc.scan_status = DocumentScanStatus.ERROR
    record_event(
        db,
        action="document.scan",
        outcome="success" if result_status != ScanStatus.ERROR else "failure",
        ctx=ctx,
        # A match that is not confirmed is the audit team's work (Sprint 20).
        organization_id=org if match.status in CLIENT_VISIBLE else audit.provider_organization_id,
        target_type="vulnerability_document",
        target_id=doc.id,
        details={
            "audit_id": str(audit.id),
            "match_id": str(match.id),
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
    if get_settings().av_scan_mode == "inline":
        scan(db, document_id, ctx)
        return
    try:
        from app.worker import vuln_scan_document_task

        vuln_scan_document_task.delay(str(document_id))
    except Exception:  # broker down: stays quarantined, picked up by the periodic rescan
        logger.exception("Could not enqueue antivirus scan for document %s", document_id)


def pending(db: Session, limit: int = 100) -> list[uuid.UUID]:
    return list(
        db.scalars(
            select(VulnerabilityDocument.id)
            .where(
                VulnerabilityDocument.scan_status.in_(SCANNABLE),
                VulnerabilityDocument.scan_attempts < 10,
            )
            .order_by(VulnerabilityDocument.uploaded_at)
            .limit(limit)
        )
    )
