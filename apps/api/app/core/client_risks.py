"""A client's risks across audits (Sprint 14, R60): statuses, labels, comparisons.

The list belongs to the client organisation. Its entries (``CRK-nnn``) come from shared
audit registers and keep every assessment an audit team gave them. The client records
what it did between audits; it never sets a level: levels exist only in the append-only
assessments written when an audit is completed. The web mirror is
``src/lib/client-risk.ts``.
"""

from __future__ import annotations

from datetime import date
from enum import StrEnum

from app.core.risks import LEVEL_ORDER, RiskStatus


class FollowStatus(StrEnum):
    OPEN = "OPEN"
    DECLARED_DONE = "DECLARED_DONE"  # the client says so; not verified by an auditor
    ACCEPTED = "ACCEPTED"  # accepted in an audit, until its review date
    CLOSED = "CLOSED"  # closed by an audit team


class ShareStatus(StrEnum):
    SHARED = "SHARED"
    PICKED = "PICKED"  # the team assesses it again: a risk of that audit
    WITHDRAWN = "WITHDRAWN"  # by the client, before the team used it
    UNUSED = "UNUSED"  # the audit ended without using it


class FollowUpdateKind(StrEnum):
    PROGRESS = "progress"
    DUE_DATE = "due_date"  # a new date, decided by a client administrator
    DONE = "done"
    REOPEN = "reopen"  # takes a "done" back


class Change(StrEnum):
    LOWER = "lower"
    SAME = "same"
    HIGHER = "higher"


# What the outcome of an audit means for the entry. Everything else stays open.
FOLLOW_OF: dict[RiskStatus, FollowStatus] = {
    RiskStatus.ACCEPTED: FollowStatus.ACCEPTED,
    RiskStatus.CLOSED: FollowStatus.CLOSED,
}
ACTIVE: frozenset[FollowStatus] = frozenset({FollowStatus.OPEN, FollowStatus.DECLARED_DONE})

REMINDER_DAYS = (30, 7)  # before the review date of an acceptance
NOTE_MIN = 5
NOTE_MAX = 5000


def follow_status(outcome: RiskStatus) -> FollowStatus:
    return FOLLOW_OF.get(outcome, FollowStatus.OPEN)


def entry_label(number: int) -> str:
    return f"CRK-{number:03d}"


def compare(before: str, after: str) -> Change:
    """Only the four levels are compared: the scales behind them may differ."""
    a, b = LEVEL_ORDER[before], LEVEL_ORDER[after]
    return Change.LOWER if b < a else Change.HIGHER if b > a else Change.SAME


def expired(until: date | None, today: date) -> bool:
    return until is not None and until < today


def reminder_step(until: date, today: date) -> str | None:
    """One reminder per threshold, one more once the date has passed."""
    days = (until - today).days
    if days < 0:
        return "expired"
    due = [d for d in REMINDER_DAYS if days <= d]
    return str(min(due)) if due else None
