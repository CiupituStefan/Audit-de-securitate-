"""The answer that carries the security log as a file, for organisations and the platform."""

from __future__ import annotations

import uuid
from collections.abc import Iterator

from fastapi import status
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.api.deps import Auth
from app.api.log_filters import aware
from app.core.context import RequestContext
from app.core.errors import AppError
from app.models import Organization
from app.schemas.security_log import FileFormat, LogFileIn
from app.services import stepup
from app.services.audit import record_event
from app.services.security_log import files, reading

MEDIA = {
    FileFormat.CSV: "text/csv; charset=utf-8",
    FileFormat.JSONL: "application/x-ndjson; charset=utf-8",
}


def answer(
    db: Session,
    auth: Auth,
    ctx: RequestContext,
    body: LogFileIn,
    org: Organization | None,
    organization_id: uuid.UUID | None = None,
) -> StreamingResponse:
    since, until = aware(body.since), aware(body.until)
    assert since is not None and until is not None
    if until <= since:
        raise AppError("security_log.period", status.HTTP_422_UNPROCESSABLE_CONTENT)
    f = reading.Filters(since, until, body.category, body.outcome, body.audit_id, body.person_id)
    files.check_period(f)
    stepup.confirm_identity(
        db,
        auth,
        ctx,
        password=body.password,
        code=body.code,
        action="security_log.file",
        organization_id=org.id if org else None,
    )
    db.commit()  # the code is spent, and nobody waits for a large file
    made = files.make(db, org, f, body.format, organization_id=organization_id)
    record_event(
        db,
        action="security_log.file",
        outcome="success",
        ctx=ctx,
        actor_user_id=auth.user.id,
        actor_email=auth.user.email,
        organization_id=org.id if org else None,
        details={
            "format": body.format.value,
            "since": since.isoformat(),
            "until": until.isoformat(),
            "events": made.events,
            "sha256": made.sha256,
            **({"last_hash": made.last_hash} if made.last_hash else {}),
        },
    )
    db.commit()

    def content() -> Iterator[bytes]:
        with made.content as fh:
            while block := fh.read(64 * 1024):
                yield block

    name = f"security-log-{org.slug if org else 'platform'}-{since:%Y-%m-%d}-{until:%Y-%m-%d}"
    return StreamingResponse(
        content(),
        media_type=MEDIA[body.format],
        headers={
            "Content-Disposition": f'attachment; filename="{name}.{body.format.value}"',
            "Content-Length": str(made.size),
            "Content-Security-Policy": "sandbox; default-src 'none'",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Content-SHA256": made.sha256,
            "X-Log-Events": str(made.events),
        },
    )
