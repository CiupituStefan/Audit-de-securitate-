"""The regular check of the stored files (Sprint 23, Q3 and Q4).

Every night a part of the files is read and compared with the SHA-256 in the database, so that
each is looked at within ``CA_STORED_FILE_CHECK_DAYS``. Nothing is repaired or deleted here.

A store that does not answer says nothing about a file, and neither does one where nothing
can be read (another bucket, a disk that is not there, rights that were taken away). Then the
check stops, tells the platform administrators, and no file is called missing.
"""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError
from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind
from app.core.config import get_settings
from app.db.base import utcnow
from app.models import User
from app.models.stored_file import StorageKey, StoredFileCheck
from app.services import notifications
from app.services.audit import record_event
from app.services.storage import (
    DocumentStore,
    Keyring,
    StorageIntegrityError,
    StorageMissingError,
    StorageRefusedError,
    UnknownKeyError,
)
from app.services.stored_files import keys
from app.services.stored_files.sources import ALL_FILES, StoredFile, again

logger = logging.getLogger("cyberaudit.storage")

NO_ANSWER = (ClientError, BotoCoreError, OSError)
# So that a small platform does not wait a month to look at its twenty files.
AT_LEAST = 50
TRY_OTHERS = 10
LONGEST = timedelta(hours=2)
# Two files at one place would be one object.
_FILES = f"(SELECT DISTINCT ON (storage_key) * FROM ({ALL_FILES}) every ORDER BY storage_key)"  # noqa: S608


@dataclass(frozen=True)
class Look:
    result: str
    key_name: str | None = None


def look(store: DocumentStore, file: StoredFile) -> Look:
    """Reads the whole file. Raises only when the store did not answer."""
    try:
        blob = store.backend.get(file.storage_key)
    except StorageMissingError:
        return Look("missing")
    except StorageRefusedError:
        return Look("refused")
    name = Keyring.name_in(blob)
    try:
        store.opened(blob, file.storage_key, sha256=file.sha256)
    except UnknownKeyError:
        return Look("no_key", name)
    except StorageIntegrityError:
        return Look("damaged", name)
    return Look("ok", name)


def record(db: Session, file: StoredFile, seen: Look, now: datetime) -> bool:
    """Keeps the result. The organisation's security log gets it when it is not what it
    was: a problem, another problem, or none any more. True for a new problem."""
    before = db.get(StoredFileCheck, file.storage_key, populate_existing=True)
    was = before.result if before else "ok"
    since = None
    if seen.result != "ok":
        since = before.problem_since if before and was != "ok" else now
    values: dict[str, Any] = {
        "source": file.source,
        "row_id": file.row_id,
        "key_name": seen.key_name,
        "checked_at": now,
        "result": seen.result,
        "problem_since": since,
    }
    db.execute(
        insert(StoredFileCheck)
        .values(storage_key=file.storage_key, **values)
        .on_conflict_do_update(index_elements=[StoredFileCheck.storage_key], set_=values)
    )
    if seen.result == was:
        return False
    record_event(
        db,
        action="file.check",
        outcome="success" if seen.result == "ok" else "failure",
        organization_id=file.organization_id,
        target_type=file.source,
        target_id=file.row_id,
        details={
            "result": seen.result,
            "kind": file.source,
            **({"audit_id": str(file.audit_id)} if file.audit_id else {}),
            **({"filename": file.filename} if file.filename else {}),
        },
    )
    return seen.result != "ok"


def _forget_what_is_gone(db: Session) -> None:
    db.execute(
        text(
            "DELETE FROM stored_file_checks c WHERE NOT EXISTS "  # noqa: S608
            f"(SELECT 1 FROM ({ALL_FILES}) f WHERE f.storage_key = c.storage_key)"
        )
    )
    db.commit()


def tonight(db: Session, now: datetime) -> list[StoredFile]:
    """Those with a problem, those never looked at, then the longest ago: enough that all
    have their turn two days before the term, and all whose turn is over."""
    days = get_settings().stored_file_check_days
    total = db.scalar(text(f"SELECT count(*) FROM {_FILES} f")) or 0  # noqa: S608
    share = max(AT_LEAST, -(-total // (days - 2)))
    rows = db.execute(
        text(
            "SELECT source, row_id, storage_key, sha256, organization_id, protected, audit_id, "  # noqa: S608
            "filename FROM ("
            "SELECT f.*, c.checked_at, c.result, row_number() OVER ("
            "ORDER BY c.checked_at NULLS FIRST, f.storage_key) AS turn "
            f"FROM {_FILES} f LEFT JOIN stored_file_checks c USING (storage_key)) q "
            "WHERE turn <= :share OR checked_at < :late OR result <> 'ok' "
            "ORDER BY checked_at NULLS FIRST, storage_key"
        ),
        {"share": share, "late": now - timedelta(days=days - 1)},
    )
    return [StoredFile(*r) for r in rows]


@dataclass
class Run:
    looked: int = 0
    found: Counter[str] = field(default_factory=Counter)
    new_problems: int = 0
    stopped: str | None = None  # why nothing more could be said

    def as_dict(self) -> dict[str, Any]:
        return {
            "looked": self.looked,
            **{k: v for k, v in sorted(self.found.items())},
            "new_problems": self.new_problems,
            "stopped": self.stopped,
        }


def _reads_something(db: Session, store: DocumentStore, but: set[str]) -> bool:
    """Whether the store gives any other file at all."""
    others = db.scalars(
        text(f"SELECT storage_key FROM {_FILES} f WHERE NOT storage_key = ANY(:but) LIMIT :n"),  # noqa: S608
        {"but": list(but), "n": TRY_OTHERS},
    ).all()
    db.rollback()
    for key in others:
        try:
            store.backend.head(key)
        except (StorageMissingError, StorageRefusedError):
            continue
        return True
    return False


def run(db: Session, store: DocumentStore, now: datetime | None = None) -> Run:
    now = now or utcnow()
    out = Run()
    _forget_what_is_gone(db)
    files = tonight(db, now)
    db.rollback()
    began = utcnow()
    absent: list[StoredFile] = []  # believed only when the store gives something
    try:
        for file in files:
            if utcnow() - began > LONGEST:
                logger.warning("the check of the stored files goes on tomorrow")
                break
            seen = look(store, file)
            if seen.result in ("missing", "refused"):
                absent.append(file)
                continue
            _keep(db, store, file, seen, now, out)
        places = {f.storage_key for f in absent}
        if absent and not out.looked and not _reads_something(db, store, places):
            out.stopped = "nothing_readable"
        if out.stopped is None:
            for file in absent:
                _keep(db, store, file, look(store, file), now, out)
    except NO_ANSWER as exc:
        db.rollback()
        out.stopped = "no_answer"
        logger.error("the check of the stored files stopped: %s", type(exc).__name__)
    _tell(db, out, now)
    db.commit()
    return out


def _keep(
    db: Session, store: DocumentStore, file: StoredFile, seen: Look, now: datetime, out: Run
) -> None:
    if seen.result != "ok":
        # It may have been moved or disposed of while it was read: whoever does that holds
        # the record until the end, so what is seen while we hold it is what is so.
        current = again(db, file, lock=True)
        if current is None:
            db.rollback()
            return
        file, seen = current, look(store, current)
    out.looked += 1
    out.found[seen.result] += 1
    out.new_problems += record(db, file, seen, now)
    if seen.result == "ok" and seen.key_name:
        keys.in_use(db, seen.key_name)
    db.commit()


def _tell(db: Session, out: Run, now: datetime) -> None:
    if not (out.new_problems or out.stopped):
        return
    admins = db.scalars(
        select(User).where(User.is_platform_admin.is_(True), User.is_active.is_(True))
    ).all()
    if out.new_problems:
        notifications.notify(
            db,
            admins,
            NotificationKind.STORED_FILES_PROBLEM,
            dedupe_key=f"stored-files:{now.isoformat()}",
            params={"count": out.new_problems, "change": "found"},
            link="/app/admin/stored-files",
            organization_id=None,  # about the platform: numbers, no organisation
        )
    if out.stopped:
        week = now.isocalendar()
        notifications.notify(
            db,
            admins,
            NotificationKind.STORED_FILES_PROBLEM,
            dedupe_key=f"stored-files-stopped:{week.year}-{week.week}",
            params={"change": out.stopped},
            link="/app/admin/stored-files",
            organization_id=None,  # about the platform: numbers, no organisation
        )


def overview(db: Session, now: datetime | None = None) -> dict[str, Any]:
    """For the page of the platform administrators: numbers and names of keys."""
    now = now or utcnow()
    days = get_settings().stored_file_check_days
    rows = db.execute(
        text(
            "SELECT f.source, c.key_name, c.result, count(*) AS n, "  # noqa: S608
            "count(*) FILTER (WHERE c.checked_at < :late) AS late, "
            "min(c.checked_at) AS oldest, max(c.checked_at) AS newest, "
            "min(c.problem_since) AS since "
            f"FROM {_FILES} f LEFT JOIN stored_file_checks c USING (storage_key) GROUP BY 1, 2, 3"
        ),
        {"late": now - timedelta(days=days)},
    ).all()
    by_key: Counter[str] = Counter()
    problems: dict[tuple[str, str], dict[str, Any]] = {}
    for r in rows:
        if r.key_name:
            by_key[r.key_name] += r.n
        if r.result not in (None, "ok"):
            p = problems.setdefault(
                (r.source, r.result),
                {"source": r.source, "result": r.result, "count": 0, "since": r.since},
            )
            p["count"] += r.n
            p["since"] = min(p["since"], r.since)
    active = get_settings().storage_encryption_key_id
    registered = db.scalars(select(StorageKey.name).where(StorageKey.retired_at.is_(None))).all()
    return {
        "total": sum(r.n for r in rows),
        "never_checked": sum(r.n for r in rows if r.result is None),
        "late": sum(r.late for r in rows),
        "days": days,
        "oldest_check_at": min((r.oldest for r in rows if r.oldest), default=None),
        "last_check_at": db.scalar(select(func.max(StoredFileCheck.checked_at))),
        "keys": [
            {"name": name, "files": by_key[name], "current": name == active}
            for name in sorted({active, *by_key, *registered}, key=lambda n: (n != active, n))
        ],
        "problems": [problems[k] for k in sorted(problems)],
    }
