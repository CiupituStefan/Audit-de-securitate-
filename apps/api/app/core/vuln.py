"""Vulnerability intelligence & risk assessment — domain vocabulary (Sprint 05).

Three kinds of data are kept strictly apart:

* **global intelligence** copied from official sources (NVD, CISA KEV, FIRST EPSS) — the
  raw record is stored next to the normalised fields and is never edited;
* **tenant data** — software inventory, matches, assessments, exceptions, remediation —
  always owned by one client organisation and, for auditor work, by one audit;
* **internal judgements** — the CYBERAUDIT PRO risk score and every auditor decision —
  stored with the inputs, model version, author and time so they can be re-checked.

Nothing here confirms a vulnerability on its own: the engine proposes, an auditor decides.
"""

from __future__ import annotations

from enum import StrEnum


class FeedSource(StrEnum):
    NVD = "nvd"
    CISA_KEV = "cisa_kev"
    FIRST_EPSS = "first_epss"


class SyncTrigger(StrEnum):
    SCHEDULED = "scheduled"
    MANUAL = "manual"


class SyncStatus(StrEnum):
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"  # stopped by a page/size cap or a later page failed; cursor kept
    FAILED = "failed"  # source unavailable / invalid answer; nothing half-applied
    SKIPPED = "skipped"  # not modified since the last run (HTTP 304 / same dataset date)


class CvssValidation(StrEnum):
    VALID = "valid"  # vector parsed, computed score equals the source score
    SCORE_MISMATCH = "score_mismatch"  # vector valid, computed score differs (kept both)
    INVALID_VECTOR = "invalid_vector"  # vector does not parse for its declared version
    VERSION_MISMATCH = "version_mismatch"  # vector prefix differs from declared version
    UNSUPPORTED_VERSION = "unsupported_version"
    MISSING = "missing"  # no vector supplied


class MatchClass(StrEnum):
    """Result of the automatic correlation rule (a technical classification, not a
    conclusion)."""

    CONFIRMED_MATCH = "CONFIRMED_MATCH"  # verified CPE + precise version inside the range
    POTENTIAL_MATCH = "POTENTIAL_MATCH"  # product identity not verified by a CPE
    VERSION_AMBIGUOUS = "VERSION_AMBIGUOUS"  # version incomplete / non-comparable
    NOT_AFFECTED = "NOT_AFFECTED"  # precise version outside every vulnerable range
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"  # no version / no product identity
    REQUIRES_REVIEW = "REQUIRES_REVIEW"  # e.g. extra platform conditions (AND nodes)


class VulnStatus(StrEnum):
    """Workflow of a CVE ↔ asset match (adapted from the sprint specification)."""

    DETECTED = "DETECTED"
    POTENTIAL_MATCH = "POTENTIAL_MATCH"
    REQUIRES_REVIEW = "REQUIRES_REVIEW"
    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    RISK_ASSESSED = "RISK_ASSESSED"
    REMEDIATION_REQUIRED = "REMEDIATION_REQUIRED"
    REMEDIATION_IN_PROGRESS = "REMEDIATION_IN_PROGRESS"
    READY_FOR_RETEST = "READY_FOR_RETEST"
    RETESTED = "RETESTED"
    CLOSED = "CLOSED"


# Initial workflow status for each automatic classification. A CONFIRMED_MATCH still
# starts as DETECTED: only an auditor can confirm.
INITIAL_STATUS: dict[MatchClass, VulnStatus] = {
    MatchClass.CONFIRMED_MATCH: VulnStatus.DETECTED,
    MatchClass.POTENTIAL_MATCH: VulnStatus.POTENTIAL_MATCH,
    MatchClass.VERSION_AMBIGUOUS: VulnStatus.REQUIRES_REVIEW,
    MatchClass.INSUFFICIENT_EVIDENCE: VulnStatus.REQUIRES_REVIEW,
    MatchClass.REQUIRES_REVIEW: VulnStatus.REQUIRES_REVIEW,
}

# Auditor decisions (provider side, finding:review). Transitions driven by other actions
# (assessment, remediation, retest) are listed separately and enforced by their services.
REVIEW_TRANSITIONS: dict[VulnStatus, frozenset[VulnStatus]] = {
    VulnStatus.DETECTED: frozenset(
        {VulnStatus.CONFIRMED, VulnStatus.FALSE_POSITIVE, VulnStatus.REQUIRES_REVIEW}
    ),
    VulnStatus.POTENTIAL_MATCH: frozenset(
        {VulnStatus.CONFIRMED, VulnStatus.FALSE_POSITIVE, VulnStatus.REQUIRES_REVIEW}
    ),
    VulnStatus.REQUIRES_REVIEW: frozenset({VulnStatus.CONFIRMED, VulnStatus.FALSE_POSITIVE}),
    VulnStatus.CONFIRMED: frozenset({VulnStatus.FALSE_POSITIVE}),
    VulnStatus.RISK_ASSESSED: frozenset({VulnStatus.FALSE_POSITIVE}),
    # Re-opening always goes back to review, never straight to a confirmed state.
    VulnStatus.FALSE_POSITIVE: frozenset({VulnStatus.REQUIRES_REVIEW}),
    VulnStatus.CLOSED: frozenset({VulnStatus.REQUIRES_REVIEW}),
}

# Statuses in which an assessment may be recorded (the match was confirmed by a human).
ASSESSABLE = frozenset(
    {
        VulnStatus.CONFIRMED,
        VulnStatus.RISK_ASSESSED,
        VulnStatus.REMEDIATION_REQUIRED,
        VulnStatus.REMEDIATION_IN_PROGRESS,
        VulnStatus.READY_FOR_RETEST,
        VulnStatus.RETESTED,
    }
)

# What the client organisation may see: only matches a human auditor confirmed.
CLIENT_VISIBLE = frozenset(
    {
        VulnStatus.CONFIRMED,
        VulnStatus.RISK_ASSESSED,
        VulnStatus.REMEDIATION_REQUIRED,
        VulnStatus.REMEDIATION_IN_PROGRESS,
        VulnStatus.READY_FOR_RETEST,
        VulnStatus.RETESTED,
        VulnStatus.CLOSED,
    }
)

REVIEW_QUEUE = frozenset(
    {VulnStatus.DETECTED, VulnStatus.POTENTIAL_MATCH, VulnStatus.REQUIRES_REVIEW}
)


class RiskLevel(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    NONE = "NONE"
    UNKNOWN = "UNKNOWN"  # no usable CVSS
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"  # essential context missing


class Exposure(StrEnum):
    INTERNET_FACING = "internet_facing"
    INTERNAL = "internal"
    ISOLATED = "isolated"
    UNKNOWN = "unknown"


class ImpactLevel(StrEnum):
    """Asset impact scales (client-declared, auditor-reviewable)."""

    UNKNOWN = "unknown"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SoftwareSource(StrEnum):
    """Where a product/version statement comes from (server-set from the actor)."""

    CLIENT_DECLARED = "client_declared"
    CLIENT_DOCUMENT = "client_document"  # client statement backed by a document reference
    AUDITOR_VERIFIED = "auditor_verified"
    SCANNER_BANNER = "scanner_banner"  # e.g. an HTTP Server header in technical evidence
    # Sprint 05.1: read from the host's package database by the enrolled local agent
    # (profile SOFTWARE_INVENTORY_READONLY). Set only by the platform from signed-task
    # evidence; never accepted from a request body.
    AGENT_COLLECTED = "agent_collected"


class ExceptionKind(StrEnum):
    RISK_ACCEPTANCE = "risk_acceptance"
    COMPENSATING_CONTROL = "compensating_control"
    TEMPORARY_EXCEPTION = "temporary_exception"


class ExceptionStatus(StrEnum):
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


class RemediationPriority(StrEnum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"
    UNSET = "UNSET"  # risk unknown: the auditor must set it


class RemediationStatus(StrEnum):
    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    DECLARED_FIXED = "DECLARED_FIXED"
    VERIFIED_FIXED = "VERIFIED_FIXED"
    NOT_FIXED = "NOT_FIXED"


class RetestResult(StrEnum):
    FIXED = "FIXED"
    NOT_FIXED = "NOT_FIXED"
    INCONCLUSIVE = "INCONCLUSIVE"


class RetestMethod(StrEnum):
    MANUAL_VERIFICATION = "manual_verification"
    TECHNICAL_EVIDENCE = "technical_evidence"  # an authorised technical task's evidence
    DOCUMENT_REVIEW = "document_review"


# Upper bound for any exception: no exception is permanent.
MAX_EXCEPTION_DAYS = 365
MATCH_RULE_VERSION = "cpe-version-rule/1"
# Sprint 05.1: distribution packages (agent-collected); see services/vuln/matching.py.
DISTRO_RULE_VERSION = "cpe-version-rule/2"
DISTRO_CPE_MAP_VERSION = "distro-cpe-map/2"  # Sprint 05.2: every entry verified
