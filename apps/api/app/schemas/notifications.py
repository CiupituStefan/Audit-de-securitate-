"""Notification schemas (Sprint 03)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from app.core.audit_domain import NotificationKind
from app.schemas.common import ApiModel


class NotificationOut(ApiModel):
    id: uuid.UUID
    kind: NotificationKind
    text: str
    params: dict[str, Any]
    audit_id: uuid.UUID | None
    link: str | None
    read_at: datetime | None
    created_at: datetime


class NotificationPage(ApiModel):
    items: list[NotificationOut]
    unread: int


class UnreadCount(ApiModel):
    unread: int


class PreferenceItem(ApiModel):
    kind: NotificationKind
    in_app: bool
    email: bool
