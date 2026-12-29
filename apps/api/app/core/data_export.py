"""A client's data export (Sprint 18): its states."""

from __future__ import annotations

from enum import StrEnum


class ExportStatus(StrEnum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    READY = "READY"
    FAILED = "FAILED"
    EXPIRED = "EXPIRED"
    DELETED = "DELETED"  # by an administrator, or replaced by a newer one


# A failed attempt goes back to the queue while attempts remain.
EXPORT_TRANSITIONS: dict[ExportStatus, frozenset[ExportStatus]] = {
    ExportStatus.QUEUED: frozenset(
        {ExportStatus.RUNNING, ExportStatus.FAILED, ExportStatus.DELETED}
    ),
    ExportStatus.RUNNING: frozenset(
        {ExportStatus.QUEUED, ExportStatus.READY, ExportStatus.FAILED, ExportStatus.DELETED}
    ),
    ExportStatus.READY: frozenset({ExportStatus.EXPIRED, ExportStatus.DELETED}),
    ExportStatus.FAILED: frozenset(),
    ExportStatus.EXPIRED: frozenset(),
    ExportStatus.DELETED: frozenset(),
}
ACTIVE_EXPORT_STATUSES = (ExportStatus.QUEUED, ExportStatus.RUNNING)


class ExportEventKind(StrEnum):
    REQUESTED = "requested"
    STARTED = "started"
    RETRIED = "retried"
    READY = "ready"
    FAILED = "failed"
    DOWNLOADED = "downloaded"
    DELETED = "deleted"
    REPLACED = "replaced"
    EXPIRED = "expired"
    ERASED = "erased"  # no copy is left in the file store


class EndingStatus(StrEnum):
    """The planned end of a relationship."""

    PLANNED = "PLANNED"
    CANCELLED = "CANCELLED"
    DONE = "DONE"  # the organisation was deactivated
