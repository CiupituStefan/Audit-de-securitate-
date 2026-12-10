"""Celery application and background tasks.

Run with: ``celery -A app.worker.celery_app worker --loglevel=INFO``
"""

from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage

from celery import Celery
from celery.schedules import crontab

from app.core.config import get_settings

logger = logging.getLogger("cyberaudit.worker")

_settings = get_settings()
celery_app = Celery("cyberaudit", broker=_settings.redis_url, backend=_settings.redis_url)
celery_app.conf.update(
    task_always_eager=_settings.celery_task_always_eager,
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_default_queue="default",
    # Technical checks never run inside Celery: they are executed by isolated cloud
    # scanners / local agents that pull signed tasks over the mTLS agent API.
    # Periodic jobs (run `celery -A app.worker.celery_app beat`).
    beat_schedule={
        "rescan-quarantined-documents": {
            "task": "app.worker.rescan_quarantined",
            "schedule": crontab(minute="*/10"),
        },
        "authorization-expiry-warnings": {
            "task": "app.worker.authorization_expiry_warnings",
            "schedule": crontab(hour=6, minute=17),
        },
        "purge-expired-documents": {
            "task": "app.worker.purge_expired_documents",
            "schedule": crontab(hour=3, minute=41),
        },
        "technical-task-maintenance": {
            "task": "app.worker.technical_maintenance",
            "schedule": crontab(minute="*"),
        },
    },
)


class ScanNotCompletedError(Exception):
    """Raised to make Celery retry a scan that ended in ``error``."""


@celery_app.task(  # type: ignore[untyped-decorator]
    name="app.worker.send_email",
    autoretry_for=(smtplib.SMTPException, OSError),
    retry_backoff=True,
    max_retries=5,
)
def send_email(to: str, subject: str, body: str) -> bool:
    settings = get_settings()
    if not settings.smtp_host:
        logger.warning("SMTP not configured; email to %s not sent (subject=%r)", to, subject)
        return False
    msg = EmailMessage()
    msg["From"] = settings.smtp_from
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as smtp:
        if settings.smtp_starttls:
            smtp.starttls()
        if settings.smtp_username and settings.smtp_password:
            smtp.login(settings.smtp_username, settings.smtp_password.get_secret_value())
        smtp.send_message(msg)
    return True


@celery_app.task(  # type: ignore[untyped-decorator]
    name="app.worker.scan_document",
    autoretry_for=(ScanNotCompletedError,),
    retry_backoff=30,
    retry_backoff_max=900,
    max_retries=6,
)
def scan_document_task(document_id: str) -> str:
    """Antivirus scan of one quarantined document (retried while clamd is unavailable)."""
    import uuid

    from app.core.audit_domain import DocumentScanStatus
    from app.db.session import get_sessionmaker
    from app.services.documents import scan_document

    with get_sessionmaker()() as db:
        doc = scan_document(db, uuid.UUID(document_id))
        db.commit()
        status = doc.scan_status if doc else None
    if status == DocumentScanStatus.ERROR:
        raise ScanNotCompletedError(document_id)
    return str(status)


@celery_app.task(name="app.worker.rescan_quarantined")  # type: ignore[untyped-decorator]
def rescan_quarantined() -> int:
    from app.db.session import get_sessionmaker
    from app.services.documents import pending_documents

    with get_sessionmaker()() as db:
        ids = pending_documents(db)
    for doc_id in ids:
        scan_document_task.delay(str(doc_id))
    return len(ids)


@celery_app.task(name="app.worker.authorization_expiry_warnings")  # type: ignore[untyped-decorator]
def authorization_expiry_warnings() -> int:
    from app.db.session import get_sessionmaker
    from app.services.lifecycle import warn_expiring_authorizations

    with get_sessionmaker()() as db:
        count = warn_expiring_authorizations(db)
        db.commit()
    return count


@celery_app.task(name="app.worker.purge_expired_documents")  # type: ignore[untyped-decorator]
def purge_expired_documents() -> int:
    from app.db.session import get_sessionmaker
    from app.services.lifecycle import purge_expired_documents as purge

    with get_sessionmaker()() as db:
        count = purge(db)
        db.commit()
    return count


@celery_app.task(name="app.worker.technical_maintenance")  # type: ignore[untyped-decorator]
def technical_maintenance() -> dict[str, int]:
    """Expire overdue technical tasks, recycle lapsed leases, purge request nonces,
    record agents that went offline."""
    from app.db.session import get_sessionmaker
    from app.services.technical.agents import report_offline
    from app.services.technical.orchestrator import expire_due, purge_request_nonces

    with get_sessionmaker()() as db:
        expired = expire_due(db)
        purged = purge_request_nonces(db)
        offline = report_offline(db)
        db.commit()
    return {"tasks": expired, "nonces": purged, "agents_offline": offline}
