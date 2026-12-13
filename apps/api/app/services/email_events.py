"""Bounces and complaints of outgoing email (Sprint 06.4, R32).

Two intakes, both provider-neutral:

* a webhook (``POST /api/v1/email/events``) signed with HMAC-SHA256 over
  ``<timestamp>.<body>`` with a secret shared with the email provider's relay or an
  adapter (``CA_EMAIL_WEBHOOK_SECRET``); the body is either the normalised JSON
  ``{"events": [{"type": "bounce"|"complaint"|"delivered", "recipient": ...,
  "status": "5.1.1", "message_id": ...}]}`` or a raw message (``message/rfc822``):
* an RFC 3464 delivery status notification (bounce) or an RFC 5965 abuse report
  (complaint, ARF), the formats any provider can forward from the Return-Path mailbox.

Policy: a permanent failure (status class 5) or a complaint suppresses the address
(``email_suppressions``, SHA-256 only); a transient failure (class 4) is only logged:
the relay retries it. Delivery (``app.services.mailer``) skips a suppressed address.
"""

from __future__ import annotations

import email
import email.policy
import hashlib
import hmac
import logging
import re
import time
from dataclasses import dataclass
from email.message import Message
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.models.email import EmailSuppression
from app.services.audit import record_event

logger = logging.getLogger("cyberaudit.mail")

STATUS = re.compile(r"^[245]\.\d{1,3}\.\d{1,3}$")
SIGNATURE_MAX_AGE = 300


def address_hash(address: str) -> str:
    return hashlib.sha256(address.strip().lower().encode()).hexdigest()


def _domain(address: str) -> str:
    return address.strip().lower().rpartition("@")[2][:253]


@dataclass(frozen=True)
class MailEvent:
    kind: str  # bounce | complaint | delivered
    recipient: str
    status: str | None = None
    message_id: str | None = None


def verify_signature(secret: str, timestamp: str, body: bytes, signature: str) -> bool:
    """HMAC-SHA256 hex of ``<timestamp>.<body>``, at most 5 minutes old."""
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs(time.time() - ts) > SIGNATURE_MAX_AGE:
        return False
    expected = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, (signature or "").strip().lower())


def _clean_status(value: str | None) -> str | None:
    if not value:
        return None
    token = value.strip().split()[0]
    return token if STATUS.match(token) else None


def parse_json_events(payload: Any) -> list[MailEvent]:
    out: list[MailEvent] = []
    for item in (payload or {}).get("events", [])[:500]:
        if not isinstance(item, dict):
            continue
        kind, rcpt = item.get("type"), item.get("recipient")
        if kind not in ("bounce", "complaint", "delivered") or not isinstance(rcpt, str):
            continue
        if "@" not in rcpt or len(rcpt) > 320:
            continue
        status = _clean_status(item.get("status"))
        if kind == "bounce" and status is None:
            # A bounce without a status code: treated as permanent only if the provider
            # says so explicitly.
            status = "5.0.0" if item.get("bounce_type") == "hard" else "4.0.0"
        mid = item.get("message_id")
        out.append(MailEvent(kind, rcpt, status, mid if isinstance(mid, str) else None))
    return out


def _fields(part: Message) -> list[Message]:
    """The per-message and per-recipient field groups of a delivery-status part."""
    payload = part.get_payload()
    if isinstance(payload, list):
        return [p for p in payload if isinstance(p, Message)]
    text = payload if isinstance(payload, str) else ""
    return [
        email.message_from_string(block) for block in re.split(r"\r?\n\r?\n", text) if block.strip()
    ]


def parse_message(raw: bytes) -> list[MailEvent]:
    """RFC 3464 DSN (multipart/report; report-type=delivery-status) or RFC 5965 ARF
    (report-type=feedback-report). Anything else yields no event."""
    msg = email.message_from_bytes(raw, policy=email.policy.compat32)
    if msg.get_content_type() != "multipart/report":
        return []
    param = msg.get_param("report-type")
    report_type = param.lower() if isinstance(param, str) else ""  # RFC 2231 tuples: none
    original_id: str | None = None
    for part in msg.walk():
        if part.get_content_type() in ("message/rfc822", "text/rfc822-headers"):
            inner = part.get_payload()
            inner_msg = inner[0] if isinstance(inner, list) and inner else None
            if inner_msg is None and isinstance(inner, str):
                inner_msg = email.message_from_string(inner)
            if isinstance(inner_msg, Message):
                original_id = inner_msg.get("Message-ID")
    events: list[MailEvent] = []
    for part in msg.walk():
        ctype = part.get_content_type()
        if report_type == "delivery-status" and ctype == "message/delivery-status":
            for group in _fields(part):
                rcpt = group.get("Final-Recipient") or group.get("Original-Recipient")
                action = (group.get("Action") or "").strip().lower()
                if not rcpt or action not in ("failed", "delayed", "delivered"):
                    continue
                address = rcpt.split(";", 1)[-1].strip().strip("<>")
                status = _clean_status(group.get("Status"))
                kind = "delivered" if action == "delivered" else "bounce"
                if action == "delayed" and status and status.startswith("5"):
                    status = "4" + status[1:]
                events.append(MailEvent(kind, address, status, original_id))
        if report_type == "feedback-report" and ctype == "message/feedback-report":
            for group in _fields(part):
                if (group.get("Feedback-Type") or "").strip().lower() != "abuse":
                    continue
                rcpt = group.get("Original-Rcpt-To")
                if rcpt:
                    events.append(
                        MailEvent("complaint", rcpt.strip().strip("<>"), None, original_id)
                    )
    return [e for e in events if "@" in e.recipient]


def apply_events(db: Session, events: list[MailEvent], *, source: str) -> dict[str, int]:
    counts = {"suppressed": 0, "transient": 0, "delivered": 0}
    for ev in events:
        ref = {
            "recipient_sha256": address_hash(ev.recipient)[:16],
            "recipient_domain": _domain(ev.recipient),
            "status": ev.status,
            "kind": ev.kind,
        }
        if ev.kind == "delivered":
            counts["delivered"] += 1
            continue
        permanent = ev.kind == "complaint" or (ev.status or "").startswith("5")
        if not permanent:
            counts["transient"] += 1
            logger.info("email transient failure reported", extra={"mail": ref})
            continue
        key = address_hash(ev.recipient)
        row = db.get(EmailSuppression, key)
        reason = "complaint" if ev.kind == "complaint" else "hard_bounce"
        if row is None:
            row = EmailSuppression(
                address_sha256=key,
                reason=reason,
                source=source,
                status_code=ev.status,
                recipient_domain=_domain(ev.recipient),
                last_message_id=(ev.message_id or "")[:255] or None,
            )
            db.add(row)
        else:
            row.events += 1
            row.last_seen_at = utcnow()
            row.status_code = ev.status or row.status_code
            if reason == "complaint":
                row.reason = "complaint"
            row.last_message_id = (ev.message_id or "")[:255] or row.last_message_id
            row.lifted_at = None  # a new permanent failure re-applies a lifted suppression
            row.lifted_by_user_id = None
        record_event(
            db,
            action="email.suppressed",
            outcome="success",
            target_type="email_recipient",
            target_id=key[:16],
            details={**ref, "reason": reason, "source": source},
        )
        counts["suppressed"] += 1
        logger.warning("email address suppressed", extra={"mail": {**ref, "reason": reason}})
    db.flush()
    return counts


def is_suppressed(db: Session, address: str) -> bool:
    row = db.scalar(
        select(EmailSuppression).where(EmailSuppression.address_sha256 == address_hash(address))
    )
    return row is not None and row.lifted_at is None
