"""Data retention, legal hold and controlled disposal (Sprint 12, R64): the closed lists.

Software computes and proposes; people decide. A period counts from the end of the
audit, never shortens the date a file was promised (``retain_until``) and never applies
while a legal hold is active. The starting periods are editable examples, not legal
advice.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from app.core.audit_domain import DocumentScanStatus


class RetentionClass(StrEnum):
    AUTHORIZATION = "authorization"  # signed authorization documents
    OPERATION_FILE = "operation_file"  # requests, questionnaires, messages, contestations
    LIBRARY_VERSION = "library_version"  # client library versions shared with an audit
    VULNERABILITY_DOCUMENT = "vulnerability_document"  # remediation evidence
    EVIDENCE = "evidence"  # raw technical evidence
    NOTIFICATION = "notification"  # read in-app notifications


# Classes that reach a disposal list. The other two are handled automatically, as the
# policy (approved by two people) says: authorization documents by the existing daily
# job, read notifications by the retention job.
LISTED: tuple[RetentionClass, ...] = (
    RetentionClass.OPERATION_FILE,
    RetentionClass.LIBRARY_VERSION,
    RetentionClass.VULNERABILITY_DOCUMENT,
    RetentionClass.EVIDENCE,
)

# Months: (lowest allowed, starting example). The highest is the same for every class.
PERIODS: dict[RetentionClass, tuple[int, int]] = {
    RetentionClass.AUTHORIZATION: (36, 120),
    RetentionClass.OPERATION_FILE: (12, 60),
    RetentionClass.LIBRARY_VERSION: (12, 60),
    RetentionClass.VULNERABILITY_DOCUMENT: (12, 60),
    RetentionClass.EVIDENCE: (12, 60),
    RetentionClass.NOTIFICATION: (3, 12),
}
PERIOD_MAX = 360


class PolicyStatus(StrEnum):
    DRAFT = "DRAFT"
    APPROVED = "APPROVED"  # in force: one per provider
    REPLACED = "REPLACED"


class HoldScope(StrEnum):
    AUDIT = "audit"
    CLIENT = "client"  # every audit of this client with this provider


class HoldStatus(StrEnum):
    ACTIVE = "ACTIVE"
    RELEASE_REQUESTED = "RELEASE_REQUESTED"  # still blocks everything
    RELEASED = "RELEASED"


BLOCKING_HOLD = (HoldStatus.ACTIVE, HoldStatus.RELEASE_REQUESTED)


class ListStatus(StrEnum):
    DRAFT = "DRAFT"  # built by the job: waits for the first administrator
    SUBMITTED = "SUBMITTED"  # waits for the second administrator
    APPROVED = "APPROVED"  # being executed
    COMPLETED = "COMPLETED"
    REJECTED = "REJECTED"
    CANCELLED = "CANCELLED"


REVIEW_LIST = (ListStatus.DRAFT, ListStatus.SUBMITTED)  # one per provider
OPEN_LIST = (*REVIEW_LIST, ListStatus.APPROVED)


class ItemStatus(StrEnum):
    PENDING = "PENDING"
    EXCLUDED = "EXCLUDED"  # by an administrator, with a note
    DISPOSED = "DISPOSED"  # the content is gone; name, size and hash stay
    SKIPPED = "SKIPPED"  # no longer eligible when executed (hold, longer policy, …)
    FAILED = "FAILED"  # the storage refused or failed: retried by the daily job


REASON_MIN = 10
NOTE_MIN = 5
TEXT_MAX = 2000
MAX_ITEMS = 2000  # per list; the rest comes with the next one
UPCOMING_DAYS = 90
REMIND_AFTER_DAYS = 14


def hold_label(number: int) -> str:
    return f"HLD-{number:03d}"


def list_label(number: int) -> str:
    return f"DSP-{number:03d}"


def add_months(moment: datetime, months: int) -> datetime:
    """Calendar months; the day is clamped to the end of a shorter month."""
    moment = moment.astimezone(UTC)
    index = moment.year * 12 + moment.month - 1 + months
    year, month = divmod(index, 12)
    first = moment.replace(year=year, month=month + 1, day=1)
    following = first.replace(
        year=year + (month + 1) // 12, month=(month + 1) % 12 + 1
    ) - timedelta(days=1)
    return first.replace(day=min(moment.day, following.day))


def disposed_at(row: Any) -> datetime | None:
    """When a stored file's content was disposed of (an infected upload also loses its
    content, but at once and for another reason)."""
    if row.scan_status != DocumentScanStatus.CLEAN:
        return None
    purged: datetime | None = row.purged_at
    return purged
