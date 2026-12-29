"""A client's list of confirmed problems to fix, across audits (Sprints 16 and 17).

The list belongs to the client organisation. Its entries (``REM-nnn``) come from the
confirmed technical findings and vulnerabilities that a completed audit left unresolved,
and from the non-compliances of its published compliance report.
The client plans, records progress and *declares* a fix; only an audit team, with
evidence, records that something was fixed. The web mirror is ``src/lib/client-fix.ts``.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Iterable
from enum import StrEnum

from app.core.audit_domain import Framework
from app.core.technical import FindingStatus, Severity
from app.core.vuln import RiskLevel, VulnStatus


class FixKind(StrEnum):
    FINDING = "finding"
    VULNERABILITY = "vulnerability"
    COMPLIANCE = "compliance"  # Sprint 17: a control that is not, or only partly, met


class FixStatus(StrEnum):
    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    DECLARED_FIXED = "DECLARED_FIXED"  # the client says so; not verified by an auditor
    ACCEPTED = "ACCEPTED"  # an approved, dated acceptance of the vulnerability
    VERIFIED = "VERIFIED"  # by an audit team, with evidence


class FixUpdateKind(StrEnum):
    PROGRESS = "progress"
    DUE_DATE = "due_date"  # a new date, decided by a client administrator
    DONE = "done"
    REOPEN = "reopen"  # takes a "done" back


class FixShareStatus(StrEnum):
    SHARED = "SHARED"
    CHECKED = "CHECKED"  # the team recorded a verification
    WITHDRAWN = "WITHDRAWN"  # by the client, before the team used it
    UNUSED = "UNUSED"  # the audit ended without verifying it


class FixResult(StrEnum):
    FIXED = "FIXED"
    NOT_FIXED = "NOT_FIXED"
    NOT_VERIFIED = "NOT_VERIFIED"  # could not be verified


ACTIVE: frozenset[FixStatus] = frozenset(
    {FixStatus.OPEN, FixStatus.IN_PROGRESS, FixStatus.DECLARED_FIXED}
)
# Work still expected from the client.
TO_DO: frozenset[FixStatus] = frozenset({FixStatus.OPEN, FixStatus.IN_PROGRESS})

NOTE_MIN = 5
NOTE_MAX = 5000

# Confirmed by a person and not resolved: what a completed audit leaves to the client.
FINDING_TO_FIX: dict[FindingStatus, FixStatus] = {
    FindingStatus.CONFIRMED: FixStatus.OPEN,
    FindingStatus.REOPENED: FixStatus.OPEN,
    FindingStatus.REMEDIATION_IN_PROGRESS: FixStatus.IN_PROGRESS,
}
MATCH_TO_FIX: dict[VulnStatus, FixStatus] = {
    VulnStatus.CONFIRMED: FixStatus.OPEN,
    VulnStatus.RISK_ASSESSED: FixStatus.OPEN,
    VulnStatus.REMEDIATION_REQUIRED: FixStatus.OPEN,
    VulnStatus.REMEDIATION_IN_PROGRESS: FixStatus.IN_PROGRESS,
    VulnStatus.READY_FOR_RETEST: FixStatus.DECLARED_FIXED,
}
MATCH_FIXED: frozenset[VulnStatus] = frozenset({VulnStatus.RETESTED, VulnStatus.CLOSED})

_LEVELS: dict[RiskLevel, Severity] = {
    RiskLevel.CRITICAL: Severity.CRITICAL,
    RiskLevel.HIGH: Severity.HIGH,
    RiskLevel.MEDIUM: Severity.MEDIUM,
    RiskLevel.LOW: Severity.LOW,
    RiskLevel.NONE: Severity.INFO,
}


def severity_of_level(level: RiskLevel | None) -> Severity | None:
    """The calculated risk of a vulnerability on the scale findings use. Unknown stays
    unknown: it is never shown as low."""
    return _LEVELS.get(level) if level is not None else None


def entry_label(number: int) -> str:
    return f"REM-{number:03d}"


def vulnerability_key(asset_id: uuid.UUID, cve_id: str, product: str) -> str:
    """The same asset, product and CVE. The version is left out: an upgrade that did not
    fix the problem leaves the same problem."""
    material = f"vuln|{asset_id}|{cve_id.upper()}|{' '.join(product.lower().split())}"
    return hashlib.sha256(material.encode()).hexdigest()


def requirement_key(framework: str, control_id: str, owner_id: uuid.UUID | None) -> str:
    """The same control of the same framework, whatever its version. A framework only one
    organisation knows is its own: two firms' "internal" lists are not the same."""
    known = framework in set(Framework)
    scope = framework if known or owner_id is None else f"{owner_id}:{framework}"
    return hashlib.sha256(f"control|{scope}|{control_id}".encode()).hexdigest()


# One step of an entry: ("update", kind) by the client or ("result", result) by a team.
Step = tuple[str, str]


def replay(start: FixStatus, steps: Iterable[Step]) -> FixStatus:
    """The status that follows from a chosen set of steps. The team of an audit sees the
    entry through this, so that it never learns of another firm's work."""
    now = start
    for what, value in steps:
        if what == "update":
            if value == FixUpdateKind.DONE:
                now = FixStatus.DECLARED_FIXED
            elif value == FixUpdateKind.REOPEN or (
                value == FixUpdateKind.PROGRESS and now == FixStatus.OPEN
            ):
                now = FixStatus.IN_PROGRESS
        elif value == FixResult.FIXED:
            now = FixStatus.VERIFIED
        elif value == FixResult.NOT_FIXED:
            now = FixStatus.OPEN
    return now
