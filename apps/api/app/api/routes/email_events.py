"""Email provider callbacks and the suppression list (Sprint 06.4, R32).

``POST /email/events`` is called by the email provider (or the relay that receives the
Return-Path mailbox), not by a user: no session, authenticated by an HMAC-SHA256
signature (``X-CA-Timestamp``, ``X-CA-Signature``) with ``CA_EMAIL_WEBHOOK_SECRET``,
5-minute window, rate-limited per IP, 1 MiB at most. A refused signature is audited.
Applying the same event twice changes nothing but a counter (idempotent).

The platform administrators can look an address up (by its hash) and lift a
suppression (audited, with a reason): for instance after the recipient's mailbox was
recreated. A new permanent failure suppresses it again.
"""

from __future__ import annotations

import json
import logging

from fastapi import APIRouter, Request, status
from pydantic import BaseModel, Field

from app.api.deps import DB, Ctx, PlatformAdmin
from app.api.ratelimit import AdminLimit, Limit, enforce
from app.core.config import get_settings
from app.core.errors import AppError, not_found
from app.db.base import utcnow
from app.models.email import EmailSuppression
from app.services import email_events
from app.services.audit import record_event

logger = logging.getLogger("cyberaudit.mail")
router = APIRouter(prefix="/email", tags=["email"])
admin_router = APIRouter(prefix="/admin/email-suppressions", tags=["admin"])

MAX_BODY = 1 << 20


@router.post("/events", status_code=status.HTTP_202_ACCEPTED)
async def email_events_webhook(request: Request, db: DB, ctx: Ctx) -> dict[str, int]:
    enforce(Limit.WEBHOOK, db, ctx, subject=None)
    secret = get_settings().email_webhook_secret
    if secret is None:
        raise not_found()
    body = await request.body()
    if len(body) > MAX_BODY:
        raise AppError("email.payload_too_large", status.HTTP_413_CONTENT_TOO_LARGE)
    if not email_events.verify_signature(
        secret.get_secret_value(),
        request.headers.get("x-ca-timestamp", ""),
        body,
        request.headers.get("x-ca-signature", ""),
    ):
        record_event(
            db,
            action="email.webhook_rejected",
            outcome="denied",
            ctx=ctx,
            details={"bytes": len(body)},
            commit=True,
        )
        raise AppError("email.signature_invalid", status.HTTP_401_UNAUTHORIZED)
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype == "application/json":
        try:
            events = email_events.parse_json_events(json.loads(body))
        except (ValueError, AttributeError):
            raise AppError("email.payload_invalid", status.HTTP_400_BAD_REQUEST) from None
        source = "webhook"
    elif ctype in ("message/rfc822", "multipart/report"):
        events = email_events.parse_message(body)
        source = "dsn"
    else:
        raise AppError("email.payload_invalid", status.HTTP_415_UNSUPPORTED_MEDIA_TYPE)
    counts = email_events.apply_events(db, events, source=source)
    db.commit()
    return {"events": len(events), **counts}


class SuppressionLookup(BaseModel):
    address: str = Field(min_length=3, max_length=320)


class SuppressionLift(SuppressionLookup):
    reason: str = Field(min_length=10, max_length=500)


class SuppressionOut(BaseModel):
    suppressed: bool
    reason: str | None = None
    status_code: str | None = None
    events: int = 0
    first_seen_at: str | None = None
    last_seen_at: str | None = None
    lifted_at: str | None = None


def _out(row: EmailSuppression | None) -> SuppressionOut:
    if row is None:
        return SuppressionOut(suppressed=False)
    return SuppressionOut(
        suppressed=row.lifted_at is None,
        reason=row.reason,
        status_code=row.status_code,
        events=row.events,
        first_seen_at=row.first_seen_at.isoformat(),
        last_seen_at=row.last_seen_at.isoformat(),
        lifted_at=row.lifted_at.isoformat() if row.lifted_at else None,
    )


@admin_router.post("/lookup", response_model=SuppressionOut, dependencies=[AdminLimit])
def lookup_suppression(body: SuppressionLookup, auth: PlatformAdmin, db: DB) -> SuppressionOut:
    return _out(db.get(EmailSuppression, email_events.address_hash(body.address)))


@admin_router.post("/lift", response_model=SuppressionOut, dependencies=[AdminLimit])
def lift_suppression(
    body: SuppressionLift, auth: PlatformAdmin, db: DB, ctx: Ctx
) -> SuppressionOut:
    row = db.get(EmailSuppression, email_events.address_hash(body.address))
    if row is None or row.lifted_at is not None:
        raise not_found()
    row.lifted_at = utcnow()
    row.lifted_by_user_id = auth.user.id
    record_event(
        db,
        action="admin.email_suppression_lifted",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        target_type="email_recipient",
        target_id=row.address_sha256[:16],
        details={
            "reason": body.reason,
            "suppression_reason": row.reason,
            "recipient_domain": row.recipient_domain,
        },
    )
    db.commit()
    return _out(row)
