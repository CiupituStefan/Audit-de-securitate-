"""A client's data export and the planned end of its access (Sprint 18)."""

from __future__ import annotations

import uuid
from datetime import date, datetime

from pydantic import Field

from app.core.data_export import ExportEventKind, ExportStatus
from app.core.i18n import Locale
from app.schemas.audits import UserRef
from app.schemas.common import ApiModel


class ExportRequestIn(ApiModel):
    """The person proves again who they are (``services/stepup.py``)."""

    password: str | None = Field(default=None, max_length=256)
    code: str = Field(min_length=6, max_length=12)
    lang: Locale


class ExportPartOut(ApiModel):
    number: int
    size_bytes: int
    sha256: str


class ExportEventOut(ApiModel):
    kind: ExportEventKind
    occurred_at: datetime
    actor: UserRef | None
    part: int | None


class ExportOut(ApiModel):
    id: uuid.UUID
    status: ExportStatus
    lang: Locale
    progress: int
    requested_at: datetime
    requested_by: UserRef | None
    snapshot_at: datetime | None
    ready_at: datetime | None
    expires_at: datetime | None
    ended_at: datetime | None
    error_code: str | None
    size_bytes: int | None
    records: int | None
    files_included: int | None
    files_left_out: int | None
    # Only while it can be downloaded.
    parts: list[ExportPartOut]
    events: list[ExportEventOut]


class DataExportsOut(ApiModel):
    exports: list[ExportOut]  # newest first
    kept_days: int
    # When the platform administrator plans to close the organisation's access.
    access_ends_on: date | None


class EndingPlanIn(ApiModel):
    planned_on: date


class EndingPlanOut(ApiModel):
    planned_on: date
    created_at: datetime
    created_by: UserRef | None


class EndingExportOut(ApiModel):
    """What the platform administrator may know of an export: that it was made."""

    ready_at: datetime | None
    downloaded: bool
    in_progress: bool


class EndingOut(ApiModel):
    """The checklist for ending a relationship. It shows; it changes and deletes nothing."""

    organization_id: uuid.UUID
    organization_name: str
    is_active: bool
    plan: EndingPlanOut | None
    export: EndingExportOut
    open_audits: int
    valid_authorizations: int
    active_agents: int
    live_tasks: int
    active_links: int
