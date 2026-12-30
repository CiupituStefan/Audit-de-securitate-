"""The security log as a file, for whoever keeps it or gives it to a monitoring system.

The same events, the same words and the same limits on what is shown as on the page, oldest
first. As JSON lines each line holds the SHA-256 of the one before it, in the format of
``audit_export``: ``python -m app.cli audit-verify`` or the few lines in
``docs/SECURITY_LOG.md`` find a line that was changed, removed or moved. That the end was
not cut off is seen from the sum of the whole file, which the log itself keeps.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from tempfile import SpooledTemporaryFile
from typing import IO, Any

from fastapi import status
from sqlalchemy import Select, select, union_all
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import AppError
from app.core.i18n import get_locale, t
from app.models import AuditEvent, Organization
from app.schemas.security_log import AuditEventOut, FileFormat
from app.services import audit_export
from app.services.compliance.importing import safe_cell
from app.services.security_log import reading

BATCH = 1000
IN_MEMORY = 4 * 1024 * 1024


@dataclass(frozen=True)
class LogFile:
    content: IO[bytes]
    events: int
    size: int
    sha256: str
    last_hash: str | None  # of the chain; only for JSON lines


def check_period(f: reading.Filters) -> tuple[datetime, datetime]:
    days = get_settings().security_log_file_max_days
    if f.since is None or f.until is None:
        raise AppError("security_log.period", status.HTTP_422_UNPROCESSABLE_CONTENT)
    # A day more: the days are chosen in the reader's own time zone.
    if f.until - f.since > timedelta(days=days + 1):
        raise AppError(
            "security_log.period_too_long", status.HTTP_422_UNPROCESSABLE_CONTENT, days=str(days)
        )
    return f.since, f.until


def _events(
    db: Session, org: Organization | None, parts: list[Select[Any]]
) -> Iterator[AuditEventOut]:
    """All of them, oldest first, some at a time. Ends below whatever is being written."""
    try:
        high = audit_export.settled_id(db, wait_seconds=10)
    except audit_export.StillWritingError as exc:
        raise AppError("security_log.busy", status.HTTP_503_SERVICE_UNAVAILABLE) from exc
    after = 0
    while True:
        wanted = [
            select(
                p.where(AuditEvent.id > after, AuditEvent.id <= high)
                .order_by(AuditEvent.id)
                .limit(BATCH)
                .subquery()
            )
            for p in parts
        ]
        found = union_all(*wanted).subquery()
        ids = db.scalars(select(found.c[0]).order_by(found.c[0]).limit(BATCH)).all()
        if not ids:
            return
        rows = db.scalars(select(AuditEvent).where(AuditEvent.id.in_(ids)).order_by(AuditEvent.id))
        events = rows.all()
        presenter = reading.Presenter(db, org, events)
        for e in events:
            yield presenter.out(e)
        after = ids[-1]
        for e in events:
            db.expunge(e)


COLUMNS = (
    "number",
    "time",
    "category",
    "what",
    "outcome",
    "actor",
    "email",
    "organization",
    "target",
    "audit",
    "ip_address",
    "browser",
    "action",
    "target_type",
    "target_id",
    "details",
    "actor_now",
)


def actor(e: AuditEventOut) -> str:
    return e.actor_name or t(f"security_log.actor.{e.actor_kind.value}", get_locale())


def _row(e: AuditEventOut) -> list[str]:
    other = e.organization.name if e.organization else e.actor_organization
    return [
        str(e.id),
        e.occurred_at.astimezone(UTC).isoformat(timespec="seconds"),
        t(f"security_log.category.{e.category.value}"),
        e.what,
        t(f"security_log.outcome.{e.outcome}"),
        actor(e),
        e.actor_email or "",
        other or "",
        e.target_name or "",
        e.audit_reference or "",
        e.ip_address or "",
        e.browser or "",
        e.action,
        e.target_type or "",
        e.target_id or "",
        json.dumps(e.details, ensure_ascii=False, sort_keys=True) if e.details else "",
        e.actor_name_now or "",
    ]


def make(
    db: Session,
    org: Organization | None,
    f: reading.Filters,
    form: FileFormat,
    *,
    organization_id: uuid.UUID | None = None,
) -> LogFile:
    """``org``: whose log; empty for the platform's, then ``organization_id`` narrows it."""
    since, until = check_period(f)
    f = replace(f, since=since, until=until, before_id=None)
    parts = (
        reading.of_platform(db, organization_id, f)
        if org is None
        else reading.of_organization(db, org, f)
    )
    most, found = get_settings().security_log_file_max_events, reading.count(db, parts)
    if found > most:  # said, never cut short
        raise AppError(
            "security_log.too_many",
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            count=str(found),
            max=str(most),
        )
    out: IO[bytes] = SpooledTemporaryFile(max_size=IN_MEMORY)  # noqa: SIM115
    digest, size, count, last = hashlib.sha256(), 0, 0, None

    def write(text: str) -> None:
        nonlocal size
        data = text.encode()
        out.write(data)
        digest.update(data)
        size += len(data)

    try:
        events = _events(db, org, parts)
        if form == FileFormat.CSV:
            line = io.StringIO(newline="")
            writer = csv.writer(line)

            def flush() -> None:
                write(line.getvalue())
                line.seek(0)
                line.truncate()

            line.write("\ufeff")  # for spreadsheet programs
            writer.writerow([t(f"security_log.column.{c}") for c in COLUMNS])
            flush()
            for e in events:
                writer.writerow([safe_cell(cell) for cell in _row(e)])
                flush()
                count += 1
        else:
            last = audit_export.GENESIS
            for e in events:
                text, last = audit_export.link(e.model_dump(mode="json"), last)
                write(text + "\n")
                count += 1
    except BaseException:
        out.close()
        raise
    out.seek(0)
    return LogFile(out, count, size, digest.hexdigest(), last)
