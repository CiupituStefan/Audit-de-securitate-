"""R10: tamper-evident export of the audit trail to central storage.

The ``audit_events`` table is append-only in the database (triggers + privileges). The
copy shipped to the log platform must be verifiable on its own: each exported line
carries the SHA-256 of the previous line, so removing, reordering or editing a line
breaks the chain from that point. An export continues the chain of the previous one
(``--after-id`` + ``--prev-hash``), so consecutive exports form one chain.

Numbers are given when an event is written, not when it is saved, so a later number can be
saved first. An export therefore ends at a number below which nothing is still being
written (:func:`settled_id`): every event is in exactly one export (R117).

Lines are canonical JSON (sorted keys, no spaces). Secrets never reach the audit
details; the redaction used for logs is applied again as a safeguard.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Iterable, Iterator
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.logs import _redact_value
from app.models import AuditEvent

GENESIS = "0" * 64


def _canonical(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)


def _event(e: AuditEvent) -> dict[str, Any]:
    return {
        "id": e.id,
        "occurred_at": e.occurred_at.isoformat(),
        "action": e.action,
        "outcome": e.outcome,
        "organization_id": str(e.organization_id) if e.organization_id else None,
        "actor_user_id": str(e.actor_user_id) if e.actor_user_id else None,
        "target_type": e.target_type,
        "target_id": e.target_id,
        "ip_address": e.ip_address,
        "request_id": e.request_id,
        "details": _redact_value("details", e.details or {}),
    }


class StillWritingError(RuntimeError):
    """A transaction that wrote an event did not end in time: nothing was exported."""


# Whoever writes an event holds this lock on the table until the transaction ends. Reading
# who holds it blocks nobody, unlike asking for a lock that excludes them.
_WRITERS = text(
    "SELECT virtualtransaction FROM pg_locks WHERE locktype = 'relation' "
    "AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) "
    "AND relation = 'audit_events'::regclass AND mode = 'RowExclusiveLock' "
    "AND pid IS DISTINCT FROM pg_backend_pid()"
)


def settled_id(db: Session, *, wait_seconds: float = 30) -> int:
    """The highest number so far, once everybody who was writing then has finished.

    Read committed, as everywhere here: what they saved is seen by the next statement."""
    high = db.scalar(select(func.max(AuditEvent.id))) or 0
    writers = set(db.scalars(_WRITERS))
    deadline = time.monotonic() + wait_seconds
    while writers:
        if time.monotonic() > deadline:
            raise StillWritingError(
                "events are still being written; nothing was exported, try again"
            )
        time.sleep(0.1)
        writers &= set(db.scalars(_WRITERS))
    return high


def link(event: dict[str, Any], prev: str) -> tuple[str, str]:
    """One line of the chain, and its hash for the next one."""
    body = {"event": event, "prev": prev}
    line_hash = hashlib.sha256(_canonical(body).encode()).hexdigest()
    return _canonical({**body, "hash": line_hash}), line_hash


def export(
    db: Session, *, after_id: int = 0, prev_hash: str = GENESIS, wait_seconds: float = 30
) -> Iterator[str]:
    """Lines of the chained export of the events with ``id > after_id``."""
    high = settled_id(db, wait_seconds=wait_seconds)
    q = (
        select(AuditEvent)
        .where(AuditEvent.id > after_id, AuditEvent.id <= high)
        .order_by(AuditEvent.id)
    )
    prev = prev_hash
    for event in db.scalars(q).yield_per(500):
        line, prev = link(_event(event), prev)
        yield line


def verify(lines: Iterable[str], *, prev_hash: str = GENESIS) -> tuple[bool, int, str]:
    """(valid, lines checked, last hash). Stops at the first broken link."""
    prev, count = prev_hash, 0
    for raw in lines:
        if not raw.strip():
            continue
        obj = json.loads(raw)
        claimed = obj.pop("hash", None)
        if obj.get("prev") != prev:
            return False, count, prev
        actual = hashlib.sha256(_canonical(obj).encode()).hexdigest()
        if claimed != actual:
            return False, count, prev
        prev, count = actual, count + 1
    return True, count, prev
