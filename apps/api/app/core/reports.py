"""Audit reporting domain (Sprint 06): report kinds, version workflow, decisions,
signatures and compliance statuses.

The version workflow is enforced twice: by ``services/reports/workflow.py`` and by the
database trigger ``report_versions_guard`` (migration 0008), so that a direct SQL
statement cannot skip a review step or modify a signed or published version.
"""

from __future__ import annotations

from enum import StrEnum


class ReportKind(StrEnum):
    EXECUTIVE = "executive"
    TECHNICAL = "technical"
    COMPLIANCE = "compliance"
    EVIDENCE_ANNEX = "evidence_annex"
    RISK_REGISTER = "risk_register"  # Sprint 09


class ReportLanguage(StrEnum):
    RO = "ro"
    EN = "en"


class VersionStatus(StrEnum):
    DRAFT = "DRAFT"
    AUDITOR_REVIEW = "AUDITOR_REVIEW"
    REVIEWER_APPROVAL = "REVIEWER_APPROVAL"
    APPROVED = "APPROVED"
    SIGNATURE_PENDING = "SIGNATURE_PENDING"
    SIGNED = "SIGNED"
    SIGNATURE_FAILED = "SIGNATURE_FAILED"
    PUBLISHED = "PUBLISHED"
    # Terminal states of versions replaced by a newer version.
    SUPERSEDED = "SUPERSEDED"  # was still in work (draft / review) when replaced
    INVALIDATED = "INVALIDATED"  # was approved but not signed when replaced


# Allowed transitions. Must stay identical to the list in migration 0008's trigger.
VERSION_TRANSITIONS: dict[VersionStatus, frozenset[VersionStatus]] = {
    VersionStatus.DRAFT: frozenset({VersionStatus.AUDITOR_REVIEW, VersionStatus.SUPERSEDED}),
    VersionStatus.AUDITOR_REVIEW: frozenset(
        {VersionStatus.REVIEWER_APPROVAL, VersionStatus.DRAFT, VersionStatus.SUPERSEDED}
    ),
    VersionStatus.REVIEWER_APPROVAL: frozenset(
        {VersionStatus.APPROVED, VersionStatus.DRAFT, VersionStatus.SUPERSEDED}
    ),
    VersionStatus.APPROVED: frozenset({VersionStatus.SIGNATURE_PENDING, VersionStatus.INVALIDATED}),
    VersionStatus.SIGNATURE_PENDING: frozenset(
        {VersionStatus.SIGNED, VersionStatus.SIGNATURE_FAILED}
    ),
    VersionStatus.SIGNATURE_FAILED: frozenset(
        {VersionStatus.SIGNATURE_PENDING, VersionStatus.INVALIDATED}
    ),
    VersionStatus.SIGNED: frozenset({VersionStatus.PUBLISHED}),
    VersionStatus.PUBLISHED: frozenset(),
    VersionStatus.SUPERSEDED: frozenset(),
    VersionStatus.INVALIDATED: frozenset(),
}

# Human-authored text may change only while the version is a draft.
EDITABLE_STATUSES = frozenset({VersionStatus.DRAFT})
# Versions whose content is final (rendered FINAL artifact stored, hash fixed).
FINAL_STATUSES = frozenset(
    {
        VersionStatus.APPROVED,
        VersionStatus.SIGNATURE_PENDING,
        VersionStatus.SIGNED,
        VersionStatus.SIGNATURE_FAILED,
        VersionStatus.PUBLISHED,
    }
)
# Versions that block a new version until they are resolved.
BLOCKING_STATUSES = frozenset({VersionStatus.SIGNATURE_PENDING})
# A replaced version in these states becomes INVALIDATED, otherwise SUPERSEDED.
INVALIDATE_ON_REPLACE = frozenset({VersionStatus.APPROVED, VersionStatus.SIGNATURE_FAILED})
# Signed and published versions are never touched by a new version.
KEPT_ON_REPLACE = frozenset(
    {
        VersionStatus.SIGNED,
        VersionStatus.PUBLISHED,
        VersionStatus.SUPERSEDED,
        VersionStatus.INVALIDATED,
    }
)
# Dashboard buckets.
DASHBOARD_BUCKETS: dict[str, frozenset[VersionStatus]] = {
    "in_work": frozenset({VersionStatus.DRAFT}),
    "in_review": frozenset({VersionStatus.AUDITOR_REVIEW, VersionStatus.REVIEWER_APPROVAL}),
    "approved": frozenset(
        {VersionStatus.APPROVED, VersionStatus.SIGNATURE_PENDING, VersionStatus.SIGNATURE_FAILED}
    ),
    "signed": frozenset({VersionStatus.SIGNED}),
    "published": frozenset({VersionStatus.PUBLISHED}),
}


class ItemDecision(StrEnum):
    """An auditor's decision on one report item (finding, vulnerability match, evidence)."""

    CONFIRM = "CONFIRM"
    REJECT = "REJECT"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class SignatureStatus(StrEnum):
    PENDING = "PENDING"
    SIGNED = "SIGNED"
    FAILED = "FAILED"


class ComplianceStatus(StrEnum):
    COMPLIANT = "COMPLIANT"
    PARTIALLY_COMPLIANT = "PARTIALLY_COMPLIANT"
    NON_COMPLIANT = "NON_COMPLIANT"
    NOT_ASSESSED = "NOT_ASSESSED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


# Audit statuses in which a report may be generated / approved. Audit transitions
# themselves are unchanged (Sprint 02/03 rules).
GENERATION_AUDIT_STATUSES = frozenset({"IN_PROGRESS", "EVIDENCE_COLLECTION", "REVIEW", "COMPLETED"})
APPROVAL_AUDIT_STATUSES = frozenset({"REVIEW", "COMPLETED"})

SNAPSHOT_SCHEMA = "report-snapshot/1"
MAX_TEXT = 20_000  # human-authored report fields
MAX_JUSTIFICATION = 4_000


# --- Sprint 06.1 (R29): asynchronous rendering ---------------------------------------------


class RenderJobStatus(StrEnum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class RenderJobKind(StrEnum):
    # Final artifacts of an approval (HTML + PDF/A, stored for good, fixed in the version).
    APPROVAL = "approval"
    # A DRAFT-marked preview (stored privately with an expiry, then purged).
    DRAFT = "draft"


# Must stay identical to the list in migration 0009's trigger.
RENDER_JOB_TRANSITIONS: dict[RenderJobStatus, frozenset[RenderJobStatus]] = {
    RenderJobStatus.QUEUED: frozenset(
        {RenderJobStatus.RUNNING, RenderJobStatus.CANCELLED, RenderJobStatus.FAILED}
    ),
    RenderJobStatus.RUNNING: frozenset(
        {
            RenderJobStatus.COMPLETED,
            RenderJobStatus.FAILED,
            RenderJobStatus.CANCELLED,
            RenderJobStatus.QUEUED,  # retry after a timeout or a lost worker
        }
    ),
    RenderJobStatus.COMPLETED: frozenset(),
    RenderJobStatus.FAILED: frozenset(),
    RenderJobStatus.CANCELLED: frozenset(),
}
ACTIVE_RENDER_STATUSES = frozenset({RenderJobStatus.QUEUED, RenderJobStatus.RUNNING})

# Artifact profile of versions approved from Sprint 06.1 on. Versions approved before
# keep artifact_profile NULL and are reproduced with the Sprint 06 pipeline (plain PDF).
ARTIFACT_PROFILE = "pdfa-2b/1"


# Sprint 17: a conclusion that something is in place needs at least one source; a
# conclusion that something is missing needs a recommendation.
NEEDS_SOURCE = frozenset({ComplianceStatus.COMPLIANT, ComplianceStatus.PARTIALLY_COMPLIANT})
NON_COMPLIANCE = frozenset({ComplianceStatus.NON_COMPLIANT, ComplianceStatus.PARTIALLY_COMPLIANT})
