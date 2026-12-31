"""Celery application and background tasks.

Run with: ``celery -A app.worker.celery_app worker --loglevel=INFO``
"""

from __future__ import annotations

import logging
import smtplib
from typing import TYPE_CHECKING, Any

from celery import Celery, signals
from celery.schedules import crontab

from app.core.config import get_settings

if TYPE_CHECKING:
    from collections.abc import Callable

    from sqlalchemy.orm import Session

    from app.models.vulnerability import FeedSyncRun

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
        # Sprint 05: official vulnerability feeds (no-op unless CA_VULN_FEEDS_ENABLED).
        "vulnerability-feeds-sync": {
            "task": "app.worker.vuln_sync_scheduled",
            "schedule": crontab(hour="*/6", minute=23),
        },
        # Sprint 06.1 (R29): lost / stalled render jobs, expired draft renderings.
        "report-render-maintenance": {
            "task": "app.worker.report_render_maintenance",
            "schedule": crontab(minute="*"),
        },
        # Sprint 18: exports left behind, waiting, due to expire or to be erased.
        "data-export-maintenance": {
            "task": "app.worker.data_export_maintenance",
            "schedule": crontab(minute="*"),
        },
        # Sprint 19: removals whose waiting period is over; ended sessions, used links.
        "people-maintenance": {
            "task": "app.worker.people_maintenance",
            "schedule": crontab(minute=23),
        },
        # Sprint 06.2: EU trusted lists (no-op unless CA_TRUST_LISTS_ENABLED); the lists
        # are issued at most every few months, refreshed twice a day.
        "trusted-lists-sync": {
            "task": "app.worker.trusted_lists_sync",
            "schedule": crontab(hour="5,17", minute=13),
        },
        # Sprint 06.2: pending remote signatures (lost callback, provider outage).
        "report-signature-maintenance": {
            "task": "app.worker.report_signature_maintenance",
            "schedule": crontab(minute="*/5"),
        },
        # Sprint 06.2 (R27): triggers / functions / grants / role attributes vs baseline.
        "db-integrity-watchdog": {
            "task": "app.worker.db_integrity_watchdog",
            "schedule": crontab(minute="*/15"),
        },
        "vulnerability-exception-maintenance": {
            "task": "app.worker.vuln_exception_maintenance",
            "schedule": crontab(hour=5, minute=47),
        },
        # Sprint 07: reminders, deadlines, request expiry, overdue remediations.
        # Sprint 12: disposal lists. The monthly job only builds them; the daily one runs
        # what two administrators approved and removes old read notifications.
        "retention-build-lists": {
            "task": "app.worker.retention_build_lists",
            "schedule": crontab(day_of_month=1, hour=4, minute=11),
        },
        "retention-daily": {
            "task": "app.worker.retention_daily",
            "schedule": crontab(hour=4, minute=37),
        },
        "sso-daily": {
            "task": "app.worker.sso_daily",
            "schedule": crontab(hour=5, minute=13),
        },
        # Sprint 23: a part of the stored files, compared with their SHA-256.
        "stored-files-check": {
            "task": "app.worker.stored_files_check",
            "schedule": crontab(hour=1, minute=19),
        },
        "client-risks-daily": {
            "task": "app.worker.client_risks_daily",
            "schedule": crontab(hour=5, minute=29),
        },
        "client-fixes-daily": {
            "task": "app.worker.client_fixes_daily",
            "schedule": crontab(hour=5, minute=41),
        },
        "operations-maintenance": {
            "task": "app.worker.operations_maintenance",
            "schedule": crontab(minute="*/15"),
        },
    },
)


# --- R10: logging and correlation ids ---------------------------------------------------


@signals.setup_logging.connect  # type: ignore[untyped-decorator]
def _setup_logging(**_: Any) -> None:
    # Connecting this signal stops Celery from installing its own handlers.
    from app.core.logs import configure_logging

    configure_logging("worker")


@signals.worker_init.connect  # type: ignore[untyped-decorator]
def _worker_starts(**_: Any) -> None:
    """Sprint 23: like the API, no work without a key that stored files need."""
    from app.services.stored_files.keys import check_at_start

    try:
        check_at_start("worker")
    except Exception as exc:  # Celery only logs what a signal raises, and goes on
        raise SystemExit(str(exc)) from exc


@signals.before_task_publish.connect  # type: ignore[untyped-decorator]
def _publish_correlation(headers: dict[str, Any] | None = None, **_: Any) -> None:
    from app.core.logs import correlation_id

    value = correlation_id.get()
    if headers is not None and value:
        headers.setdefault("correlation_id", value)


@signals.task_prerun.connect  # type: ignore[untyped-decorator]
def _task_correlation(task: Any = None, **_: Any) -> None:
    import uuid

    from app.core.logs import correlation_id

    request = getattr(task, "request", None)
    value = getattr(request, "correlation_id", None)
    if getattr(request, "is_eager", False) and correlation_id.get() and not value:
        return  # an eager task runs inside the caller's context and keeps its id
    # A worker process runs many tasks: never inherit the previous task's id.
    correlation_id.set(str(value or f"task-{uuid.uuid4()}"))


class ScanNotCompletedError(Exception):
    """Raised to make Celery retry a scan that ended in ``error``."""


@celery_app.task(  # type: ignore[untyped-decorator]
    bind=True,
    name="app.worker.send_email",
    autoretry_for=(smtplib.SMTPException, OSError),
    retry_backoff=True,
    retry_backoff_max=600,
    retry_jitter=True,
    max_retries=5,
    rate_limit=_settings.smtp_rate_limit,
)
def send_email(
    self: Any,
    to: str,
    subject: str,
    body: str,
    message_id: str | None = None,
    template: str = "generic",
    notification_id: str | None = None,
) -> bool:
    """Delivery through app.services.mailer (TLS verified, idempotent by Message-ID,
    content-free delivery log). ``message_id`` is chosen when the email is queued, so
    every retry of this task carries the same one.

    Sprint 06.6: every failed attempt is logged as a WARNING ("email delivery attempt
    failed"), and the last one as an ERROR ("email delivery failed permanently"), with
    the content-free recipient reference only. The Loki rules MailDeliveryFailing and
    MailDeliveryFailed alert on them."""
    from app.services.mailer import deliver, recipient_ref

    try:
        result = deliver(to, subject, body, message_id=message_id, template=template)
    except (smtplib.SMTPException, OSError) as exc:
        ref = {"template": template, "message_id": message_id, **recipient_ref(to)}
        ref["error"] = type(exc).__name__
        ref["attempt"] = self.request.retries + 1
        if self.request.retries >= self.max_retries:
            logger.error("email delivery failed permanently", extra={"mail": ref})
            _notification_state(notification_id, "failed", type(exc).__name__)
        else:
            logger.warning("email delivery attempt failed", extra={"mail": ref})
        raise
    _notification_state(
        notification_id,
        {"disabled": "unavailable", "duplicate": "sent"}.get(result, result),
        None,
    )
    return result != "disabled"


def _notification_state(notification_id: str | None, state: str, error: str | None) -> None:
    """Sprint 07: record a notification e-mail's delivery outcome (failures are listed
    on the platform dashboard). Best effort: delivery itself never depends on it."""
    if not notification_id:
        return
    import uuid

    from app.db.session import get_sessionmaker
    from app.services.notifications import mark_email

    try:
        with get_sessionmaker()() as db:
            mark_email(db, uuid.UUID(notification_id), state, error)
            db.commit()
    except Exception:
        logger.exception("could not record notification e-mail state")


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


@celery_app.task(name="app.worker.retention_build_lists")  # type: ignore[untyped-decorator]
def retention_build_lists() -> int:
    """Monthly: one disposal list per provider with something eligible. Deletes nothing."""
    from app.db.session import get_sessionmaker
    from app.services.retention.disposal import build_all

    with get_sessionmaker()() as db:
        return build_all(db)


@celery_app.task(name="app.worker.retention_execute")  # type: ignore[untyped-decorator]
def retention_execute(list_id: str) -> dict[str, int]:
    """Runs one approved disposal list, file by file (idempotent)."""
    import uuid

    from app.db.session import get_sessionmaker
    from app.services.retention.disposal import execute

    with get_sessionmaker()() as db:
        return execute(db, uuid.UUID(list_id))


@celery_app.task(name="app.worker.retention_daily")  # type: ignore[untyped-decorator]
def retention_daily() -> dict[str, int]:
    from app.db.session import get_sessionmaker
    from app.services.retention.disposal import execute_all, purge_notifications

    with get_sessionmaker()() as db:
        return {"lists": execute_all(db), "notifications": purge_notifications(db)}


@celery_app.task(name="app.worker.sso_daily")  # type: ignore[untyped-decorator]
def sso_daily() -> dict[str, int]:
    from app.db.session import get_sessionmaker
    from app.services.sso.maintenance import purge_attempts, remind

    with get_sessionmaker()() as db:
        return {"reminders": remind(db), "attempts": purge_attempts(db)}


@celery_app.task(name="app.worker.client_risks_daily")  # type: ignore[untyped-decorator]
def client_risks_daily() -> int:
    """Sprint 14: treatments due, acceptances to review, owners who left."""
    from datetime import date

    from app.db.session import get_sessionmaker
    from app.services.risks.following import remind

    with get_sessionmaker()() as db:
        return remind(db, date.today())


@celery_app.task(name="app.worker.client_fixes_daily")  # type: ignore[untyped-decorator]
def client_fixes_daily() -> int:
    """Sprint 16: problems to fix that are due or overdue, owners who left."""
    from datetime import date

    from app.db.session import get_sessionmaker
    from app.services.fixes.following import remind

    with get_sessionmaker()() as db:
        return remind(db, date.today())


@celery_app.task(name="app.worker.stored_files_check")  # type: ignore[untyped-decorator]
def stored_files_check() -> dict[str, Any]:
    from app.db.session import get_sessionmaker
    from app.services.storage import get_document_store
    from app.services.stored_files.checks import run

    with get_sessionmaker()() as db:
        done = run(db, get_document_store()).as_dict()
    logger.info("stored files checked", extra=done)
    return done


@celery_app.task(name="app.worker.rescan_quarantined")  # type: ignore[untyped-decorator]
def rescan_quarantined() -> int:
    from app.db.session import get_sessionmaker
    from app.services.documents import pending_documents
    from app.services.vuln.documents import pending as pending_vuln_documents

    with get_sessionmaker()() as db:
        ids = pending_documents(db)
        vuln_ids = pending_vuln_documents(db)
    for doc_id in ids:
        scan_document_task.delay(str(doc_id))
    for doc_id in vuln_ids:
        vuln_scan_document_task.delay(str(doc_id))
    from app.services.operations.files import pending as pending_operation_files

    with get_sessionmaker()() as db:
        op_ids = pending_operation_files(db)
    for file_id in op_ids:
        operation_scan_file_task.delay(str(file_id))
    from app.services.library.files import pending as pending_library_versions

    with get_sessionmaker()() as db:
        lib_ids = pending_library_versions(db)
    for version_id in lib_ids:
        library_scan_version_task.delay(str(version_id))
    return len(ids) + len(vuln_ids) + len(op_ids) + len(lib_ids)


@celery_app.task(  # type: ignore[untyped-decorator]
    name="app.worker.vuln_scan_document",
    autoretry_for=(ScanNotCompletedError,),
    retry_backoff=30,
    retry_backoff_max=900,
    max_retries=6,
)
def vuln_scan_document_task(document_id: str) -> str:
    """Antivirus scan of one quarantined remediation document (Sprint 05)."""
    import uuid

    from app.core.audit_domain import DocumentScanStatus
    from app.db.session import get_sessionmaker
    from app.services.vuln.documents import scan

    with get_sessionmaker()() as db:
        doc = scan(db, uuid.UUID(document_id))
        db.commit()
        status = doc.scan_status if doc else None
    if status == DocumentScanStatus.ERROR:
        raise ScanNotCompletedError(document_id)
    return str(status)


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
    from app.services.technical.agent_logs import purge_receipts
    from app.services.technical.agents import report_offline
    from app.services.technical.orchestrator import expire_due, purge_request_nonces

    with get_sessionmaker()() as db:
        expired = expire_due(db)
        purged = purge_request_nonces(db)
        offline = report_offline(db)
        receipts = purge_receipts(db)
        db.commit()
    return {
        "tasks": expired,
        "nonces": purged,
        "agents_offline": offline,
        "agent_log_receipts": receipts,
    }


def _run_sync(db: Session, source: str, **kwargs: Any) -> str:
    from app.core.vuln import FeedSource
    from app.services.vuln import feeds

    table: dict[str, Callable[..., FeedSyncRun]] = {
        FeedSource.NVD.value: feeds.sync_nvd,
        FeedSource.CISA_KEV.value: feeds.sync_kev,
        FeedSource.FIRST_EPSS.value: feeds.sync_epss,
    }
    fn = table[source]
    try:
        run = fn(db, **kwargs)
    except feeds.SyncAlreadyRunningError:
        return "already_running"
    return str(run.status.value)


@celery_app.task(name="app.worker.vuln_sync_scheduled")  # type: ignore[untyped-decorator]
def vuln_sync_scheduled() -> dict[str, str]:
    """KEV catalogue, NVD incremental window + KEV backfill, then EPSS. Each source is
    independent: one being unavailable does not stop the others."""
    if not get_settings().vuln_feeds_enabled:
        return {"status": "disabled"}
    from app.db.session import get_sessionmaker

    out: dict[str, str] = {}
    with get_sessionmaker()() as db:
        out["kev"] = _run_sync(db, "cisa_kev")
        out["nvd"] = _run_sync(db, "nvd", mode="incremental")
        out["nvd_backfill"] = _run_sync(db, "nvd", mode="backfill")
        out["epss"] = _run_sync(db, "first_epss")
    return out


@celery_app.task(name="app.worker.vuln_manual_sync")  # type: ignore[untyped-decorator]
def vuln_manual_sync(source: str, params: dict[str, str], user_id: str) -> str:
    """Started by a platform administrator through the API (rate limited, audited)."""
    import uuid

    from app.core.vuln import SyncTrigger
    from app.db.session import get_sessionmaker

    kwargs: dict[str, Any] = {"trigger": SyncTrigger.MANUAL, "user_id": uuid.UUID(user_id)}
    if source == "nvd":
        kwargs["mode"] = params.get("mode", "incremental")
        if params.get("cve_id"):
            kwargs["cve_id"] = params["cve_id"]
        if params.get("virtual_match"):
            kwargs["virtual_match"] = params["virtual_match"]
    with get_sessionmaker()() as db:
        return _run_sync(db, source, **kwargs)


@celery_app.task(  # type: ignore[untyped-decorator]
    name="app.worker.operation_scan_file",
    autoretry_for=(ScanNotCompletedError,),
    retry_backoff=30,
    retry_backoff_max=900,
    max_retries=6,
)
def operation_scan_file_task(file_id: str) -> str:
    """Antivirus scan of one quarantined request / message file (Sprint 07)."""
    import uuid

    from app.core.audit_domain import DocumentScanStatus
    from app.db.session import get_sessionmaker
    from app.services.operations.files import scan

    with get_sessionmaker()() as db:
        row = scan(db, uuid.UUID(file_id))
        db.commit()
        status = row.scan_status if row else None
    if status == DocumentScanStatus.ERROR:
        raise ScanNotCompletedError(file_id)
    return str(status)


@celery_app.task(  # type: ignore[untyped-decorator]
    name="app.worker.library_scan_version",
    autoretry_for=(ScanNotCompletedError,),
    retry_backoff=30,
    retry_backoff_max=900,
    max_retries=6,
)
def library_scan_version_task(version_id: str) -> str:
    """Antivirus scan of one quarantined library document version (Sprint 10)."""
    import uuid

    from app.core.audit_domain import DocumentScanStatus
    from app.db.session import get_sessionmaker
    from app.services.library.files import scan

    with get_sessionmaker()() as db:
        row = scan(db, uuid.UUID(version_id))
        db.commit()
        status = row.scan_status if row else None
    if status == DocumentScanStatus.ERROR:
        raise ScanNotCompletedError(version_id)
    return str(status)


@celery_app.task(name="app.worker.operations_maintenance")  # type: ignore[untyped-decorator]
def operations_maintenance() -> dict[str, int]:
    """Sprint 07: reminders, deadlines, request expiry and overdue remediations."""
    from app.db.session import get_sessionmaker
    from app.services.operations.maintenance import run

    with get_sessionmaker()() as db:
        result = run(db)
        db.commit()
    return result


@celery_app.task(name="app.worker.vuln_exception_maintenance")  # type: ignore[untyped-decorator]
def vuln_exception_maintenance() -> dict[str, int]:
    """Expire vulnerability exceptions and send periodic-review reminders."""
    from app.db.session import get_sessionmaker
    from app.services.vuln.workflow import exception_maintenance

    with get_sessionmaker()() as db:
        result = exception_maintenance(db)
        db.commit()
    return result


@celery_app.task(  # type: ignore[untyped-decorator]
    name="app.worker.render_report_job",
    bind=True,
    acks_late=True,
    reject_on_worker_lost=False,
)
def render_report_job(self: Any, job_id: str) -> str:
    """Sprint 06.1 (R29): render one report version (see services/reports/jobs.py).

    Idempotent: a job is claimed only while QUEUED, so a duplicated or redelivered
    message does nothing. Retries are scheduled by the job itself (attempt counter in
    the database), not by Celery, so they survive a worker restart."""
    import socket
    import uuid

    from app.services.reports.jobs import run_job

    ref = f"{socket.gethostname()}:{self.request.id or ''}"
    return run_job(uuid.UUID(job_id), worker_ref=ref)


@celery_app.task(name="app.worker.report_render_maintenance")  # type: ignore[untyped-decorator]
def report_render_maintenance() -> dict[str, int]:
    from app.db.session import get_sessionmaker
    from app.services.reports.jobs import maintenance

    with get_sessionmaker()() as db:
        return maintenance(db)


@celery_app.task(  # type: ignore[untyped-decorator]
    name="app.worker.build_data_export",
    bind=True,
    acks_late=True,
    reject_on_worker_lost=False,
)
def build_data_export(self: Any, export_id: str) -> str:
    """Sprint 18: produce one client's data export (services/export/jobs.py). A repeated
    message does nothing: only a QUEUED export is claimed."""
    import socket
    import uuid

    from app.services.export.jobs import run

    return run(uuid.UUID(export_id), worker_ref=f"{socket.gethostname()}:{self.request.id or ''}")


@celery_app.task(name="app.worker.data_export_maintenance")  # type: ignore[untyped-decorator]
def data_export_maintenance() -> dict[str, int]:
    from app.db.session import get_sessionmaker
    from app.services.export.jobs import maintenance

    with get_sessionmaker()() as db:
        return maintenance(db)


@celery_app.task(name="app.worker.people_maintenance")  # type: ignore[untyped-decorator]
def people_maintenance() -> dict[str, int]:
    from app.db.session import get_sessionmaker
    from app.services import platform_admins
    from app.services.people import removal, terms

    with get_sessionmaker()() as db:
        offers = len(platform_admins.expire(db))
        db.commit()
        return {"offers_expired": offers, **terms.purge(db), **removal.run_due(db)}


@celery_app.task(name="app.worker.trusted_lists_sync")  # type: ignore[untyped-decorator]
def trusted_lists_sync() -> dict[str, Any]:
    """Download and verify the LOTL and the configured national trusted lists. A list
    that fails a check is stored as REJECTED (audited, logged at ERROR); the previous
    accepted version stays in use until it expires."""
    if not get_settings().trust_lists_enabled:
        return {"status": "disabled"}
    from app.db.session import get_sessionmaker
    from app.services.trust.sync import sync

    with get_sessionmaker()() as db:
        report = sync(db)
        db.commit()
    result = report.as_dict()
    # One line per run (statuses only) for the staleness alert; refusals are also
    # logged at ERROR by the sync itself.
    logger.info(
        "trusted lists sync finished",
        extra={
            "ok": report.ok,
            "lotl": (result.get("lotl") or {}).get("status"),
            "lists": {k: v.get("status") for k, v in (result.get("lists") or {}).items()},
        },
    )
    return result


@celery_app.task(name="app.worker.db_integrity_watchdog")  # type: ignore[untyped-decorator]
def db_integrity_watchdog() -> dict[str, Any]:
    """R27: any change of the protected database objects since the recorded baseline is
    logged at CRITICAL and audited (``db.integrity_drift``) for the alert pipeline."""
    from app.db.integrity import check
    from app.db.roles import roles_from_settings
    from app.db.session import get_sessionmaker
    from app.services.audit import record_event

    roles = roles_from_settings(get_settings())
    with get_sessionmaker()() as db:
        result = check(db.connection(), list(roles.all()) if roles else [])
        if not result.ok:
            logger.critical(
                "database integrity drift: %d change(s) since baseline %s",
                len(result.drift),
                result.baseline_id,
                extra={"event": "db.integrity_drift", "drift": result.drift[:50]},
            )
            record_event(
                db,
                action="db.integrity_drift",
                outcome="failure",
                target_type="database",
                target_id=result.baseline_id or "none",
                details={"drift": result.drift[:200], "live_digest": result.live_digest},
            )
            db.commit()
    return result.as_dict()


@celery_app.task(name="app.worker.check_signed_copy")  # type: ignore[untyped-decorator]
def check_signed_copy(signature_id: str) -> str:
    """Judge the signed report that its signer uploaded. Repeating it does nothing."""
    import uuid

    from app.db.session import get_sessionmaker
    from app.models import ReportSignature
    from app.services.reports.workflow import finish_signed_copy

    with get_sessionmaker()() as db:
        row = db.get(ReportSignature, uuid.UUID(signature_id))
        if row is None:
            return "gone"
        row = finish_signed_copy(db, row)
        db.commit()
        return row.status.value


@celery_app.task(name="app.worker.report_signature_maintenance")  # type: ignore[untyped-decorator]
def report_signature_maintenance() -> dict[str, int]:
    from app.db.session import get_sessionmaker
    from app.services.reports.workflow import signature_maintenance

    with get_sessionmaker()() as db:
        return signature_maintenance(db)
