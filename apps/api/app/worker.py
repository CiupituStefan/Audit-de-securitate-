"""Celery application and background tasks.

Run with: ``celery -A app.worker.celery_app worker --loglevel=INFO``
"""

from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage

from celery import Celery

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
    # Technical-scan tasks will be routed to a dedicated, isolated queue/worker pool.
    task_routes={"app.worker.scan.*": {"queue": "scans"}},
)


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
