"""What the security log can be searched by, the same for its pages and its files."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import Depends, Query, status

from app.core.errors import AppError
from app.core.security_log import LogCategory
from app.services.security_log.reading import Filters


def aware(value: datetime | None) -> datetime | None:
    """A time without a zone is taken as UTC, as everywhere in the API."""
    return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


def log_filters(
    since: datetime | None = None,
    until: datetime | None = None,
    category: LogCategory | None = None,
    outcome: Literal["success", "failure", "denied"] | None = None,
    audit_id: uuid.UUID | None = None,
    person_id: uuid.UUID | None = None,
    before_id: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
) -> Filters:
    since, until = aware(since), aware(until)
    if since and until and until <= since:
        raise AppError("security_log.period", status.HTTP_422_UNPROCESSABLE_CONTENT)
    return Filters(since, until, category, outcome, audit_id, person_id, before_id)


LogFilters = Annotated[Filters, Depends(log_filters)]
