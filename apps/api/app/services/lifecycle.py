"""Scheduled lifecycle jobs: authorization expiry warnings and document retention."""

from __future__ import annotations

import logging
from datetime import date, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import (
    AuthorizationStatus,
    DocumentScanStatus,
    NotificationKind,
    TeamRole,
)
from app.core.config import get_settings
from app.core.rbac import Permission
from app.db.base import utcnow
from app.models import Audit, AuditAuthorization, AuthorizationDocument
from app.services import notifications
from app.services.audit import record_event
from app.services.storage import RetentionActiveError, StorageError, get_document_store

logger = logging.getLogger("cyberaudit.lifecycle")


def warn_expiring_authorizations(db: Session, today: date | None = None) -> int:
    """Notify once per authorization when it enters the warning window."""
    today = today or date.today()
    horizon = today + timedelta(days=get_settings().authorization_expiry_warning_days)
    rows = db.execute(
        select(AuditAuthorization, Audit)
        .join(Audit, Audit.id == AuditAuthorization.audit_id)
        .where(
            AuditAuthorization.status == AuthorizationStatus.APPROVED,
            AuditAuthorization.valid_until >= today,
            AuditAuthorization.valid_until <= horizon,
        )
    ).all()
    created = 0
    for authorization, audit in rows:
        recipients = notifications.team_users(db, audit.id, [TeamRole.LEAD_AUDITOR])
        recipients += notifications.org_users_with(
            db, audit.client_organization_id, Permission.AUTHORIZATION_APPROVE
        )
        created += notifications.notify(
            db,
            recipients,
            NotificationKind.AUTHORIZATION_EXPIRING,
            dedupe_key=f"authorization_expiring:{authorization.id}:{authorization.valid_until}",
            audit_id=audit.id,
            params={
                "reference": audit.reference,
                "version": authorization.version,
                "date": authorization.valid_until.isoformat(),
                "days": (authorization.valid_until - today).days,
            },
            link=f"/app/audits/{audit.id}/authorizations",
        )
    return created


def purge_expired_documents(db: Session, now: datetime | None = None) -> int:
    """Delete stored objects whose retention ended; metadata and hashes are kept."""
    now = now or utcnow()
    rows = db.execute(
        select(AuthorizationDocument, AuditAuthorization)
        .join(AuditAuthorization, AuditAuthorization.id == AuthorizationDocument.authorization_id)
        .where(
            AuthorizationDocument.scan_status == DocumentScanStatus.CLEAN,
            AuthorizationDocument.purged_at.is_(None),
            AuthorizationDocument.retain_until < now,
        )
    ).all()
    purged = 0
    store = get_document_store()
    for doc, authorization in rows:
        # Never purge the evidence of an authorization that is still in force.
        if (
            authorization.status == AuthorizationStatus.APPROVED
            and authorization.valid_until >= now.date()
        ):
            continue
        try:
            store.delete(
                authorization.client_organization_id,
                doc.storage_key,
                retain_until=doc.retain_until,
                now=now,
            )
        except (RetentionActiveError, StorageError, OSError) as exc:
            logger.warning("Could not purge document %s: %s", doc.id, type(exc).__name__)
            continue
        doc.purged_at = now
        record_event(
            db,
            action="document.purge",
            outcome="success",
            organization_id=authorization.client_organization_id,
            target_type="authorization_document",
            target_id=doc.id,
            details={"audit_id": str(authorization.audit_id), "reason": "retention_expired"},
        )
        purged += 1
    return purged
