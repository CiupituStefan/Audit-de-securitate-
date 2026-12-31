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
from app.core.retention import RetentionClass, add_months
from app.db.base import utcnow
from app.models import Audit, AuditAuthorization, AuthorizationDocument
from app.services import notifications
from app.services.audit import record_event
from app.services.retention import holds
from app.services.retention.common import lock_client
from app.services.retention.eligibility import closed_on
from app.services.retention.policies import in_force, months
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


def _policy_allows(db: Session, audit: Audit, now: datetime) -> bool:
    policy = in_force(db, audit.provider_organization_id)
    if policy is None:
        return True
    closed = closed_on(audit)
    period = months(policy, RetentionClass.AUTHORIZATION)
    return closed is not None and add_months(closed, period) <= now


def purge_expired_documents(db: Session, now: datetime | None = None) -> int:
    """Delete the authorization documents whose retention ended; metadata and hashes are
    kept. Automatic, because the date was fixed when the document was stored.

    Sprint 12: never under a legal hold; where the provider has an approved retention
    policy, its period (from the end of the audit) must have passed as well, so a policy
    can only keep a document longer. Marked as purged only when the content is gone."""
    now = now or utcnow()
    rows = db.execute(
        select(AuthorizationDocument, AuditAuthorization, Audit)
        .join(AuditAuthorization, AuditAuthorization.id == AuthorizationDocument.authorization_id)
        .join(Audit, Audit.id == AuditAuthorization.audit_id)
        .where(
            AuthorizationDocument.scan_status == DocumentScanStatus.CLEAN,
            AuthorizationDocument.purged_at.is_(None),
            AuthorizationDocument.retain_until < now,
        )
    ).all()
    purged = 0
    store = get_document_store()
    clients = {a.client_organization_id for _, _, a in rows}
    for client_id in sorted(clients, key=str):
        lock_client(db, client_id)
    held = holds.index(db, clients)
    for doc, authorization, audit in rows:
        if held.covers(audit) or not _policy_allows(db, audit, now):
            continue
        # Whoever encrypts it again (Sprint 23) holds the record while the object is
        # written: without waiting here, a deleted file could come back.
        db.refresh(doc, with_for_update=True)
        if doc.purged_at is not None:
            continue
        # Never purge the evidence of an authorization that is still in force.
        if (
            authorization.status == AuthorizationStatus.APPROVED
            and authorization.valid_until >= now.date()
        ):
            continue
        try:
            store.dispose(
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
