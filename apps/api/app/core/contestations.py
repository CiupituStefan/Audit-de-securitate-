"""Formal contestation of findings (Sprint 11, R51): grounds, statuses and rules.

A contestation (``CTS-nnn`` per audit) is the client's position on a confirmed
technical finding or vulnerability match. Opening one changes nothing: only an
independent reviewer's decision changes the item, through one of the closed set of
changes below.
"""

from __future__ import annotations

from enum import StrEnum

from app.core.technical import CLIENT_VISIBLE_FINDINGS, FindingStatus, Severity
from app.core.vuln import CLIENT_VISIBLE, RemediationPriority, VulnStatus


class TargetKind(StrEnum):
    FINDING = "finding"  # a technical finding
    VULNERABILITY = "vulnerability"  # a CVE <-> asset match


class Grounds(StrEnum):
    FALSE_POSITIVE = "false_positive"
    OUT_OF_SCOPE = "out_of_scope"
    COMPENSATING_CONTROL = "compensating_control"
    SEVERITY = "severity"  # severity or priority too high
    ALREADY_FIXED = "already_fixed"  # fixed before the test
    OTHER = "other"


class ContestStatus(StrEnum):
    OPEN = "OPEN"  # waits for the audit team's response
    MORE_INFO = "MORE_INFO"  # the team asked the client for evidence (once)
    RESPONDED = "RESPONDED"  # waits for the independent reviewer's decision
    UPHELD = "UPHELD"
    PARTIALLY_UPHELD = "PARTIALLY_UPHELD"
    DISMISSED = "DISMISSED"
    WITHDRAWN = "WITHDRAWN"


# Must stay identical to the partial unique index and the trigger of migration 0016.
OPEN_CONTEST = frozenset({ContestStatus.OPEN, ContestStatus.MORE_INFO, ContestStatus.RESPONDED})
DECISIONS = frozenset(
    {ContestStatus.UPHELD, ContestStatus.PARTIALLY_UPHELD, ContestStatus.DISMISSED}
)


class ChangeKind(StrEnum):
    """What an upheld contestation changes (closed set)."""

    FALSE_POSITIVE = "false_positive"  # finding REJECTED / match FALSE_POSITIVE
    OUT_OF_SCOPE = "out_of_scope"  # same transition, recorded as out of scope
    SEVERITY = "severity"  # finding: a lower severity
    PRIORITY = "priority"  # match with a remediation: a lower priority
    EXCEPTION = "exception"  # match: an exception request, approved by the client side


CHANGES: dict[TargetKind, frozenset[ChangeKind]] = {
    TargetKind.FINDING: frozenset(
        {ChangeKind.FALSE_POSITIVE, ChangeKind.OUT_OF_SCOPE, ChangeKind.SEVERITY}
    ),
    TargetKind.VULNERABILITY: frozenset(
        {
            ChangeKind.FALSE_POSITIVE,
            ChangeKind.OUT_OF_SCOPE,
            ChangeKind.PRIORITY,
            ChangeKind.EXCEPTION,
        }
    ),
}

# Statuses in which the client may open a contestation.
CONTESTABLE_FINDING = frozenset(
    {FindingStatus.CONFIRMED, FindingStatus.REMEDIATION_IN_PROGRESS, FindingStatus.REOPENED}
)
CONTESTABLE_VULN = frozenset(
    {
        VulnStatus.CONFIRMED,
        VulnStatus.RISK_ASSESSED,
        VulnStatus.REMEDIATION_REQUIRED,
        VulnStatus.REMEDIATION_IN_PROGRESS,
    }
)

# "Not a finding" after a contestation. The ordinary review can reject only before the
# remediation starts; remediation continues during a contestation, so an upheld one may
# reject from any client-visible status. Used only by the reviewer's decision.
CONTESTED_REJECT_FINDING = CLIENT_VISIBLE_FINDINGS
CONTESTED_REJECT_VULN = CLIENT_VISIBLE

SEVERITY_ORDER = [
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
]
# From the lowest to the highest.
PRIORITY_ORDER = [
    RemediationPriority.P4,
    RemediationPriority.P3,
    RemediationPriority.P2,
    RemediationPriority.P1,
]


class Stage(StrEnum):
    """The deadline that the lead auditor may extend once."""

    RESPONSE = "response"
    DECISION = "decision"


RESPONSE_DAYS = 10
DECISION_DAYS = 5
MAX_EXTENSION_DAYS = 30
REMIND_WITHIN_DAYS = 2

STATEMENT_MIN = 20
REASON_MIN = 10
NOTE_MIN = 5
TEXT_MAX = 4000
MAX_FILES = 10


def label(number: int) -> str:
    return f"CTS-{number:03d}"


def lower_severity(current: Severity, new: Severity) -> bool:
    return SEVERITY_ORDER.index(new) < SEVERITY_ORDER.index(current)


def lower_priority(current: RemediationPriority, new: RemediationPriority) -> bool:
    """``UNSET`` has no rank: any set priority may replace it, never the reverse."""
    if new == RemediationPriority.UNSET:
        return False
    if current == RemediationPriority.UNSET:
        return True
    return PRIORITY_ORDER.index(new) < PRIORITY_ORDER.index(current)
