"""Audit/security event recording.

Every security-relevant action (authentication, MFA, permission denials,
administrative changes) must call :func:`record_event`. Events are written in the
caller's transaction when ``commit=False``; authentication failures use
``commit=True`` so they persist even when the request itself fails.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any, Literal

from sqlalchemy.orm import Session

from app.core.context import RequestContext
from app.core.logs import correlation_id
from app.models import AuditEvent

logger = logging.getLogger("cyberaudit.audit")

Outcome = Literal["success", "failure", "denied"]


def record_event(
    db: Session,
    *,
    action: str,
    outcome: Outcome,
    ctx: RequestContext | None = None,
    actor_user_id: uuid.UUID | None = None,
    actor_email: str | None = None,
    organization_id: uuid.UUID | None = None,
    target_type: str | None = None,
    target_id: str | uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
    commit: bool = False,
) -> AuditEvent:
    event = AuditEvent(
        action=action,
        outcome=outcome,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        organization_id=organization_id,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        ip_address=ctx.ip_address if ctx else None,
        user_agent=ctx.user_agent if ctx else None,
        # Outside a request (worker, CLI) the correlation id of the task that runs.
        request_id=ctx.request_id if ctx else correlation_id.get(),
        details=details or {},
    )
    db.add(event)
    if commit:
        db.commit()
    logger.info(
        "audit action=%s outcome=%s actor=%s org=%s target=%s:%s",
        action,
        outcome,
        actor_user_id,
        organization_id,
        target_type,
        target_id,
    )
    return event
