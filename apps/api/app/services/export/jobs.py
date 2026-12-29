"""One export, from the request to its last copy being erased.

States: QUEUED -> RUNNING -> READY -> EXPIRED or DELETED; RUNNING -> QUEUED is a retry while
attempts remain; anything unfinished can be stopped (DELETED) or FAILED. As the report jobs
(``app/services/reports/jobs.py``):

* one active export per organisation (unique index) and a limit on how many run at once;
* a worker claims an export only while it is QUEUED, so a repeated queue message does
  nothing; it holds a lease that it renews, so an export left behind is taken up again;
* a part's row is committed before its content is stored, and the worker looks again
  afterwards: whatever happens, no archive is in the store without a row that is still to be
  erased. ``erased_at`` is written only when no version of the object is left;
* the row of the export is locked for a download and for its end, so an expired or deleted
  export cannot be downloaded.
"""

from __future__ import annotations

import logging
import tempfile
import time
import uuid
from collections.abc import Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi import status
from sqlalchemy import func, or_, select, text
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind
from app.core.config import get_settings
from app.core.data_export import (
    ACTIVE_EXPORT_STATUSES,
    EXPORT_TRANSITIONS,
    ExportEventKind,
    ExportStatus,
)
from app.core.errors import AppError
from app.core.i18n import normalize_locale
from app.core.rbac import Permission
from app.db.base import utcnow
from app.models import DataExport, DataExportEvent, DataExportPart, Organization, User
from app.services import notifications
from app.services.audit import record_event
from app.services.export import build
from app.services.export.archive import MIB, Part, TooLargeError
from app.services.export.reader import ReadError, snapshot
from app.services.export.tables import FORMAT_VERSION
from app.services.storage import StorageError, get_document_store, new_key

logger = logging.getLogger("cyberaudit.export")

LEASE = timedelta(minutes=15)  # renewed at every step
ENDED = (ExportStatus.FAILED, ExportStatus.EXPIRED, ExportStatus.DELETED)
LINK = "/app/data-export?org={org}"


class _StoppedError(Exception):
    """The export was deleted, or another worker took it over."""


class _DeadlineError(Exception):
    pass


def err(code: str, http: int = status.HTTP_409_CONFLICT, **params: object) -> AppError:
    return AppError(f"export.{code}", http, None, **{k: str(v) for k, v in params.items()})


# --- the record --------------------------------------------------------------------------


def _event(
    db: Session,
    export: DataExport,
    kind: ExportEventKind,
    actor: uuid.UUID | None = None,
    **details: Any,
) -> None:
    db.add(
        DataExportEvent(
            export_id=export.id,
            organization_id=export.organization_id,
            kind=kind.value,
            actor_user_id=actor,
            details=details,
        )
    )


def _audit(db: Session, export: DataExport, action: str, outcome: Any, **details: Any) -> None:
    """For steps without a person's request; the routes record their own with its context."""
    record_event(
        db,
        action=f"data_export.{action}",
        outcome=outcome,
        organization_id=export.organization_id,
        target_type="data_export",
        target_id=export.id,
        details=details,
    )


def _move(export: DataExport, to: ExportStatus, actor: uuid.UUID | None = None) -> None:
    if to not in EXPORT_TRANSITIONS[ExportStatus(export.status)]:
        raise err("not_available", current=export.status)
    export.status = to.value
    if to in ENDED:
        export.ended_at = utcnow()
        export.ended_by_user_id = actor


def _locked(db: Session, export_id: uuid.UUID) -> DataExport | None:
    return db.scalar(
        select(DataExport)
        .where(DataExport.id == export_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def _tell(
    db: Session,
    export: DataExport,
    kind: NotificationKind,
    *,
    only: uuid.UUID | None = None,
    actor_id: uuid.UUID | None = None,
    **params: Any,
) -> None:
    people = notifications.org_users_with(db, export.organization_id, Permission.CLIENT_DATA_EXPORT)
    notifications.notify(
        db,
        [u for u in people if only is None or u.id == only],
        kind,
        dedupe_key=f"{kind.value}:{export.id}",
        organization_id=export.organization_id,
        params=params,
        link=LINK.format(org=export.organization_id),
        actor_id=actor_id,
    )


# --- asking and ending (API) ---------------------------------------------------------------


def active(db: Session, organization_id: uuid.UUID) -> DataExport | None:
    return db.scalar(
        select(DataExport).where(
            DataExport.organization_id == organization_id,
            DataExport.status.in_(ACTIVE_EXPORT_STATUSES),
        )
    )


def check_can_ask(db: Session, organization_id: uuid.UUID) -> None:
    if active(db, organization_id) is not None:
        raise err("in_progress")
    limit = get_settings().data_export_max_per_day
    recent = db.scalar(
        select(func.count())
        .select_from(DataExport)
        .where(
            DataExport.organization_id == organization_id,
            DataExport.requested_at > utcnow() - timedelta(days=1),
        )
    )
    if (recent or 0) >= limit:
        raise err("daily_limit", status.HTTP_429_TOO_MANY_REQUESTS, limit=limit)


def request(db: Session, organization: Organization, actor: User, lang: str) -> DataExport:
    """The caller has confirmed the person's identity. Commits nothing."""
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"),
        {"k": f"data-export:{organization.id}"},
    )
    check_can_ask(db, organization.id)
    export = DataExport(
        organization_id=organization.id,
        requested_by_user_id=actor.id,
        requested_at=utcnow(),
        lang=normalize_locale(lang) or "ro",
        status=ExportStatus.QUEUED.value,
        progress=0,
        attempts=0,
        max_attempts=get_settings().data_export_max_attempts,
    )
    db.add(export)
    db.flush()
    _event(db, export, ExportEventKind.REQUESTED, actor.id)
    _tell(
        db,
        export,
        NotificationKind.DATA_EXPORT_REQUESTED,
        actor_id=actor.id,
        name=actor.full_name,
        organization=organization.name,
    )
    return export


def dispatch(export_id: uuid.UUID, db: Session | None = None, *, countdown: int = 0) -> None:
    """After the commit. A lost queue message is sent again by :func:`maintenance`."""
    if get_settings().data_export_mode == "inline":
        run(export_id, db=db)
        return
    try:
        from app.worker import build_data_export

        build_data_export.apply_async(args=[str(export_id)], countdown=countdown)
    except Exception:
        logger.exception("could not queue data export %s; maintenance will", export_id)


def delete(db: Session, export: DataExport, actor: User) -> None:
    """Ends an export before its time, finished or not. The caller commits, then erases."""
    locked = _locked(db, export.id)
    assert locked is not None
    _move(locked, ExportStatus.DELETED, actor.id)
    _event(db, locked, ExportEventKind.DELETED, actor.id)


def kept_parts(db: Session, export: DataExport) -> list[DataExportPart]:
    """What can be downloaded: the parts of the attempt that succeeded."""
    return list(
        db.scalars(
            select(DataExportPart)
            .where(
                DataExportPart.export_id == export.id,
                DataExportPart.attempt == export.attempts,
                DataExportPart.erased_at.is_(None),
            )
            .order_by(DataExportPart.number)
        )
    )


def download(db: Session, export_id: uuid.UUID, number: int, actor: User) -> tuple[bytes, str]:
    """One part, whole and checked against its sum. The caller commits."""
    # Shared: people may download at once, but the end of the export waits for them.
    export = db.scalar(
        select(DataExport)
        .where(DataExport.id == export_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    if export is None or export.status != ExportStatus.READY.value:
        raise err("not_available", current=export.status if export else "")
    if export.expires_at is None or export.expires_at <= utcnow():
        raise err("not_available", current=ExportStatus.EXPIRED.value)
    part = next((p for p in kept_parts(db, export) if p.number == number), None)
    if part is None:
        raise err("no_such_part", status.HTTP_404_NOT_FOUND)
    data = get_document_store().get(export.organization_id, part.storage_key, sha256=part.sha256)
    _event(db, export, ExportEventKind.DOWNLOADED, actor.id, part=number)
    return data, part.sha256


# --- erasing -------------------------------------------------------------------------------


def _erase_part(db: Session, part_id: uuid.UUID) -> bool:
    part = db.scalar(
        select(DataExportPart)
        .where(DataExportPart.id == part_id, DataExportPart.erased_at.is_(None))
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    )
    if part is None:
        db.rollback()
        return False
    now = utcnow()
    try:
        get_document_store().dispose(
            part.organization_id, part.storage_key, retain_until=None, now=now
        )
    except (StorageError, OSError) as exc:
        # The row still says that it is there: the next maintenance tries again.
        db.rollback()
        logger.warning("could not erase data export part %s: %s", part_id, type(exc).__name__)
        return False
    part.erased_at = now
    db.commit()
    return True


def _erase_parts(db: Session, export_id: uuid.UUID, ids: Sequence[uuid.UUID]) -> int:
    erased = sum(_erase_part(db, part_id) for part_id in ids)
    if erased:
        left = db.scalar(
            select(func.count())
            .select_from(DataExportPart)
            .where(DataExportPart.export_id == export_id, DataExportPart.erased_at.is_(None))
        )
        export = db.get(DataExport, export_id, populate_existing=True)
        if export is not None and not left and export.status in ENDED:
            _event(db, export, ExportEventKind.ERASED, parts=erased)
            _audit(db, export, "erased", "success", parts=erased)
    db.commit()
    return erased


def erase(db: Session, export_id: uuid.UUID) -> int:
    """Remove for good every part that nobody may download any more: of an export that
    ended, or of an attempt before the current one. A worker still at it keeps its own
    parts until it notices or its lease lapses."""
    now = utcnow()
    ids = list(
        db.scalars(
            select(DataExportPart.id)
            .join(DataExport, DataExport.id == DataExportPart.export_id)
            .where(
                DataExport.id == export_id,
                DataExportPart.erased_at.is_(None),
                or_(
                    DataExportPart.attempt < DataExport.attempts,
                    DataExport.status == ExportStatus.QUEUED.value,
                    DataExport.status.in_(ENDED)
                    & or_(DataExport.lease_expires_at.is_(None), DataExport.lease_expires_at < now),
                ),
            )
            .order_by(DataExportPart.number)
        )
    )
    return _erase_parts(db, export_id, ids)


# --- the work (worker) -----------------------------------------------------------------------


def _claim(db: Session, export_id: uuid.UUID, worker_ref: str) -> DataExport | None:
    db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended('data-export:claim', 0))"))
    export = _locked(db, export_id)
    if export is None or export.status != ExportStatus.QUEUED.value:
        db.rollback()
        return None
    running = db.scalar(
        select(func.count())
        .select_from(DataExport)
        .where(DataExport.status == ExportStatus.RUNNING.value)
    )
    if (running or 0) >= get_settings().data_export_max_running:
        db.rollback()  # stays QUEUED; maintenance sends it again
        return None
    now = utcnow()
    export.attempts += 1
    export.started_at = now
    export.lease_expires_at = now + LEASE
    export.worker_ref = worker_ref[:120]
    export.progress = 0
    _move(export, ExportStatus.RUNNING)
    _event(db, export, ExportEventKind.STARTED, attempt=export.attempts)
    db.commit()
    return export


class _Work:
    """What a running attempt does to its own record. Every step looks whether the export
    is still this attempt's, and renews its lease."""

    def __init__(self, db: Session, export: DataExport, inline: bool) -> None:
        self.db = db
        self.export_id = export.id
        self.organization_id = export.organization_id
        self.attempt = export.attempts
        self.deadline = time.monotonic() + get_settings().data_export_timeout_seconds
        self.size = 0
        self._progress = 0
        self._reading = inline  # one connection: nothing can be written while it reads
        self._renewed = time.monotonic()

    def mine(self) -> DataExport:
        export = _locked(self.db, self.export_id)
        if (
            export is None
            or export.status != ExportStatus.RUNNING.value
            or export.attempts != self.attempt
        ):
            self.db.rollback()
            raise _StoppedError
        export.lease_expires_at = utcnow() + LEASE
        return export

    def read(self) -> None:
        """The database has been read; from here on only files and disk."""
        self._reading = False

    def progress(self, percent: int) -> None:
        now = time.monotonic()
        if now > self.deadline:
            raise _DeadlineError
        if self._reading or (percent <= self._progress and now - self._renewed < 30):
            return
        self.mine().progress = percent
        self.db.commit()
        self._progress, self._renewed = max(percent, self._progress), now

    def store(self, part: Part) -> None:
        key = new_key(self.organization_id, "exports", str(self.export_id))
        self.mine()
        row = DataExportPart(
            export_id=self.export_id,
            organization_id=self.organization_id,
            attempt=self.attempt,
            number=part.number,
            storage_key=key,
            sha256=part.sha256,
            size_bytes=part.size,
        )
        self.db.add(row)
        self.db.commit()
        store = get_document_store()
        store.put(self.organization_id, key, part.file.read_bytes())
        store.get(self.organization_id, key, sha256=part.sha256)  # as it was written
        self.size += part.size
        try:
            self.mine()
        except _StoppedError:
            # Ended meanwhile, and perhaps already swept: what was just stored goes too.
            store.dispose(self.organization_id, key, retain_until=None, now=utcnow())
            raise
        self.db.commit()


def run(export_id: uuid.UUID, *, db: Session | None = None, worker_ref: str = "") -> str:
    """Produce one export. Returns its final (or current) status."""
    if db is not None:
        return _run(db, export_id, inline=True, worker_ref=worker_ref or "inline")
    from app.db.session import get_sessionmaker

    with get_sessionmaker()() as session:
        return _run(session, export_id, inline=False, worker_ref=worker_ref or "worker")


def _run(db: Session, export_id: uuid.UUID, *, inline: bool, worker_ref: str) -> str:
    export = _claim(db, export_id, worker_ref)
    if export is None:
        return db.scalar(select(DataExport.status).where(DataExport.id == export_id)) or "MISSING"
    work = _Work(db, export, inline)
    try:
        erase(db, export_id)  # what an earlier attempt left
        summary, snapshot_at = _produce(db, export, work, inline)
        return _finish(db, work, summary, snapshot_at)
    except _StoppedError:
        return _stopped(db, work)
    except _DeadlineError:
        return _fail(db, work, "timeout", retry=True)
    except TooLargeError:
        return _fail(db, work, "too_large", retry=False)
    except build.RequesterGoneError:
        return _fail(db, work, "requester_gone", retry=False)
    except ReadError as exc:
        logger.error("data export %s: a page could not be read: %s", export_id, exc)
        return _fail(db, work, "read_error", retry=True)
    except (StorageError, OSError) as exc:
        logger.warning("data export %s: %s", export_id, type(exc).__name__)
        return _fail(db, work, "storage_error", retry=True)
    except Exception:
        logger.exception("data export %s failed", export_id)
        return _fail(db, work, "internal_error", retry=True)


def _produce(
    db: Session, export: DataExport, work: _Work, inline: bool
) -> tuple[dict[str, Any], datetime]:
    settings = get_settings()
    organization_id, user_id = export.organization_id, export.requested_by_user_id
    lang = normalize_locale(export.lang) or "ro"
    db.commit()
    work_dir = settings.data_export_work_dir or None
    with tempfile.TemporaryDirectory(prefix="ca-export-", dir=work_dir) as tmp:
        root = Path(tmp)
        with snapshot(inline=db if inline else None) as picture:
            snapshot_at = picture.scalar(select(func.statement_timestamp()))
            assert snapshot_at is not None
            collected = build.collect(
                picture,
                root / "spool",
                organization_id=organization_id,
                user_id=user_id,
                lang=lang,
                snapshot_at=snapshot_at,
                progress=work.progress,
            )
        work.read()
        summary = build.pack(
            collected,
            root,
            get_document_store(),
            organization_id,
            part_bytes=settings.data_export_part_mb * MIB,
            total_bytes=settings.data_export_max_mb * MIB,
            done=work.store,
            progress=work.progress,
        )
    return summary, snapshot_at


def _finish(db: Session, work: _Work, summary: dict[str, Any], snapshot_at: datetime) -> str:
    export = work.mine()
    now = utcnow()
    export.snapshot_at = snapshot_at
    export.ready_at = now
    export.expires_at = now + timedelta(days=get_settings().data_export_ttl_days)
    export.format_version = FORMAT_VERSION
    export.size_bytes = work.size
    export.summary = summary
    export.progress = 100
    export.lease_expires_at = None
    export.error_code = None
    _move(export, ExportStatus.READY)
    _event(db, export, ExportEventKind.READY, size_bytes=work.size)
    _audit(db, export, "ready", "success", size_bytes=work.size)
    # One copy at a time: the newer one takes the place of the older.
    older = db.scalars(
        select(DataExport)
        .where(
            DataExport.organization_id == export.organization_id,
            DataExport.status == ExportStatus.READY.value,
            DataExport.id != export.id,
        )
        .with_for_update()
    ).all()
    for row in older:
        _move(row, ExportStatus.DELETED)
        _event(db, row, ExportEventKind.REPLACED, by=str(export.id))
        _audit(db, row, "replaced", "success", by=str(export.id))
    _tell(
        db,
        export,
        NotificationKind.DATA_EXPORT_READY,
        date=f"{export.expires_at:%Y-%m-%d}",
    )
    ids = [row.id for row in older]
    db.commit()
    for old in ids:
        erase(db, old)
    return ExportStatus.READY.value


def _stopped(db: Session, work: _Work) -> str:
    db.rollback()
    ids = db.scalars(
        select(DataExportPart.id).where(
            DataExportPart.export_id == work.export_id,
            DataExportPart.attempt == work.attempt,
            DataExportPart.erased_at.is_(None),
        )
    ).all()
    _erase_parts(db, work.export_id, ids)
    return db.scalar(select(DataExport.status).where(DataExport.id == work.export_id)) or ""


def _fail(db: Session, work: _Work, code: str, *, retry: bool) -> str:
    db.rollback()
    try:
        export = work.mine()
    except _StoppedError:
        return _stopped(db, work)
    _give_up_or_retry(db, export, code, retry=retry)
    now_status, attempts = export.status, export.attempts
    db.commit()
    erase(db, export.id)
    if now_status == ExportStatus.QUEUED.value and get_settings().data_export_mode == "worker":
        dispatch(export.id, countdown=min(300, 10 * 2 ** (attempts - 1)))
    return now_status


def _give_up_or_retry(db: Session, export: DataExport, code: str, *, retry: bool) -> None:
    export.error_code = code
    export.lease_expires_at = None
    if retry and export.attempts < export.max_attempts:
        _move(export, ExportStatus.QUEUED)
        _event(db, export, ExportEventKind.RETRIED, error=code)
        return
    _move(export, ExportStatus.FAILED)
    _event(db, export, ExportEventKind.FAILED, error=code)
    _audit(db, export, "failed", "failure", error=code)
    _tell(
        db,
        export,
        NotificationKind.DATA_EXPORT_FAILED,
        only=export.requested_by_user_id,
    )


# --- maintenance ------------------------------------------------------------------------------


def expire(db: Session, now: datetime | None = None) -> int:
    now = now or utcnow()
    due = db.scalars(
        select(DataExport)
        .where(DataExport.status == ExportStatus.READY.value, DataExport.expires_at <= now)
        .with_for_update(skip_locked=True)
    ).all()
    for export in due:
        _move(export, ExportStatus.EXPIRED)
        _event(db, export, ExportEventKind.EXPIRED)
        _audit(db, export, "expired", "success")
    db.commit()
    return len(due)


def erase_all(db: Session) -> int:
    """Before a downgrade to a version that does not know exports: ends them all and
    erases every archive. Returns how many archives are left."""
    for export in db.scalars(
        select(DataExport).where(DataExport.status.not_in(ENDED)).with_for_update()
    ).all():
        _move(export, ExportStatus.DELETED)
        _event(db, export, ExportEventKind.DELETED)
        _audit(db, export, "deleted", "success", reason="erase_all")
    db.commit()
    kept = select(DataExportPart.export_id, DataExportPart.id).where(
        DataExportPart.erased_at.is_(None)
    )
    for export_id, part_id in db.execute(kept).all():
        _erase_parts(db, export_id, [part_id])
    return len(db.execute(kept).all())


def maintenance(db: Session) -> dict[str, int]:
    """Take up what was left behind, end what is due, erase what is not to be kept."""
    now = utcnow()
    lost = db.scalars(
        select(DataExport)
        .where(DataExport.status == ExportStatus.RUNNING.value, DataExport.lease_expires_at < now)
        .with_for_update(skip_locked=True)
    ).all()
    for export in lost:
        _give_up_or_retry(db, export, "lease_expired", retry=True)
    db.commit()
    expired = expire(db, now)
    to_erase = db.scalars(
        select(DataExportPart.export_id)
        .join(DataExport, DataExport.id == DataExportPart.export_id)
        .where(
            DataExportPart.erased_at.is_(None),
            or_(
                DataExport.status != ExportStatus.READY.value,
                DataExportPart.attempt < DataExport.attempts,
            ),
        )
        .distinct()
    ).all()
    erased = sum(erase(db, export_id) for export_id in to_erase)
    waiting = db.scalars(
        select(DataExport.id)
        .where(DataExport.status == ExportStatus.QUEUED.value)
        .order_by(DataExport.requested_at)
    ).all()
    db.commit()
    if get_settings().data_export_mode == "worker":
        for waiting_id in waiting:
            dispatch(waiting_id)
    return {"lost": len(lost), "expired": expired, "erased": erased, "waiting": len(waiting)}
