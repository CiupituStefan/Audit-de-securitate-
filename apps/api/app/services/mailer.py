"""Outgoing email delivery (Sprint 06.3).

One function, ``deliver``, used by the Celery task ``app.worker.send_email``:

- TLS: with ``CA_SMTP_STARTTLS`` the relay certificate and host name are verified
  (``CA_SMTP_CA_FILE`` or the system store). Outside development a login over a
  connection without TLS is refused: the password would travel in clear.
- Idempotency: every message carries a ``Message-ID`` chosen once, when it is queued.
  After a successful hand-over the id is recorded in Redis (``SET NX``, 14 days); a
  retry of the same task (worker restart, ``acks_late`` redelivery, a network error
  after the relay accepted the message) finds the record and does not send again.
- Rate limit: the Celery task is limited per worker (``CA_SMTP_RATE_LIMIT``).
- DKIM: when a selector, domain and private key are configured, the message is signed
  (``app.services.dkim``) before it leaves the application.
- Sprint 06.4 (R32): an address that hard-bounced or complained (suppression list,
  ``app.services.email_events``) is skipped ("suppressed"); the envelope sender can be
  a separate bounce mailbox (``CA_SMTP_RETURN_PATH``) whose reports feed that list.
- Logging: the delivery log carries the message id, a hash of the recipient address,
  the recipient domain, the template name and the outcome; never the address, the
  subject or the body (they can hold personal data or one-time links).
"""

from __future__ import annotations

import hashlib
import logging
import smtplib
import ssl
import uuid
from email.message import EmailMessage
from email.utils import formatdate
from typing import Any

from app.core.config import Settings, get_settings

logger = logging.getLogger("cyberaudit.mail")

SENT_TTL_SECONDS = 14 * 24 * 3600


class MailConfigError(RuntimeError):
    """Delivery refused by configuration (not retried)."""


def new_message_id(settings: Settings | None = None) -> str:
    settings = settings or get_settings()
    domain = (settings.smtp_from or "cyberaudit.invalid").rpartition("@")[2] or "localhost"
    return f"<{uuid.uuid4()}@{domain}>"


def recipient_ref(address: str) -> dict[str, str]:
    normalized = address.strip().lower()
    return {
        "recipient_sha256": hashlib.sha256(normalized.encode()).hexdigest()[:16],
        "recipient_domain": normalized.rpartition("@")[2],
    }


def _suppressed(to: str) -> bool:
    """Suppression list check. If the database cannot be read the message is sent
    (security notifications matter more than sender reputation) and it is logged."""
    try:
        from app.db.session import get_sessionmaker
        from app.services.email_events import is_suppressed

        with get_sessionmaker()() as db:
            return is_suppressed(db, to)
    except Exception:
        logger.warning("email suppression list unavailable; message sent unchecked")
        return False


def _sent_store(settings: Settings) -> Any | None:
    if not settings.redis_url or settings.celery_task_always_eager:
        return None
    import redis

    return redis.Redis.from_url(settings.redis_url, socket_timeout=5)


def build_message(
    to: str, subject: str, body: str, message_id: str, settings: Settings
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = settings.smtp_from
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = formatdate(usegmt=True)
    msg["Message-ID"] = message_id
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(body)
    return msg


def wire_bytes(msg: EmailMessage, settings: Settings) -> bytes:
    """The bytes handed to the relay: DKIM-signed when configured."""
    if settings.smtp_dkim_selector and settings.smtp_dkim_domain and settings.smtp_dkim_key:
        from app.services.dkim import sign_message

        return sign_message(
            msg,
            selector=settings.smtp_dkim_selector,
            domain=settings.smtp_dkim_domain,
            private_key_pem=settings.smtp_dkim_key.get_secret_value().encode(),
        )
    return msg.as_bytes(policy=msg.policy.clone(linesep="\r\n"))


def deliver(
    to: str,
    subject: str,
    body: str,
    *,
    message_id: str | None = None,
    template: str = "generic",
    settings: Settings | None = None,
) -> str:
    """Hand one message to the relay. Returns "sent", "duplicate", "suppressed" or
    "disabled"."""
    settings = settings or get_settings()
    ref = {"template": template, **recipient_ref(to)}
    if not settings.smtp_host:
        logger.warning("SMTP not configured; email not sent", extra={"mail": ref})
        return "disabled"
    if (
        settings.smtp_username
        and not settings.smtp_starttls
        and settings.environment != "development"
    ):
        raise MailConfigError("SMTP login without TLS is refused outside development")
    message_id = message_id or new_message_id(settings)
    ref["message_id"] = message_id
    if _suppressed(to):
        logger.info(
            "email not sent: recipient suppressed (bounce or complaint)", extra={"mail": ref}
        )
        return "suppressed"
    key = "email:sent:" + hashlib.sha256(message_id.encode()).hexdigest()
    store = _sent_store(settings)
    if store is not None and store.exists(key):
        logger.info("email already delivered; retry skipped", extra={"mail": ref})
        return "duplicate"
    raw = wire_bytes(build_message(to, subject, body, message_id, settings), settings)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as smtp:
        if settings.smtp_starttls:
            context = ssl.create_default_context(cafile=settings.smtp_ca_file or None)
            smtp.starttls(context=context)
        if settings.smtp_username and settings.smtp_password:
            smtp.login(settings.smtp_username, settings.smtp_password.get_secret_value())
        refused = smtp.sendmail(settings.smtp_return_path or settings.smtp_from, [to], raw)
    if store is not None:
        store.set(key, "1", nx=True, ex=SENT_TTL_SECONDS)
    if refused:
        logger.warning("email partly refused by the relay", extra={"mail": ref})
    logger.info("email handed to the relay", extra={"mail": ref})
    return "sent"
