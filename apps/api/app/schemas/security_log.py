"""Sprint 20: the security log as its readers see it."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from app.core.security_log import LogCategory
from app.schemas.audits import LogActorKind, OrgRef
from app.schemas.common import ApiModel


class AuditEventOut(ApiModel):
    """An event as its reader may see it (``app/core/security_log.py``)."""

    id: int
    occurred_at: datetime
    category: LogCategory
    action: str
    what: str  # the same in the reader's language
    outcome: str
    actor_kind: LogActorKind
    actor_name: str | None
    # Only of the organisation's own people, like the address and the browser.
    actor_email: str | None
    actor_organization: str | None  # when it is another one
    organization: OrgRef | None = None  # recorded for; only for platform administrators
    target_type: str | None
    target_id: str | None
    target_name: str | None
    audit_id: uuid.UUID | None
    audit_reference: str | None
    ip_address: str | None
    browser: str | None
    details: dict[str, Any]


class LogPersonOut(ApiModel):
    id: uuid.UUID
    full_name: str
    organization: str | None  # when it is another one


class LogAuditOut(ApiModel):
    id: uuid.UUID
    reference: str
    title: str


class LogFiltersOut(ApiModel):
    """What the log can be searched by, and from when it is complete."""

    people: list[LogPersonOut]
    audits: list[LogAuditOut]
    categories: list[LogCategory]
    complete_since: datetime
    file_max_days: int
