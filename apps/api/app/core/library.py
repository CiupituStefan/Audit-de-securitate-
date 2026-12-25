"""Client document library (Sprint 10): types, classifications, statuses and rules.

A library belongs to a client organisation. A document (``DOC-nnn``) has immutable,
scanned versions. A version is shared with one audit at a time (the share freezes that
version); the audit team reviews it and links it as evidence. A document informs the
auditor and never decides: nothing here sets a compliance status, a risk level, a
finding status or a verdict.
"""

from __future__ import annotations

from enum import StrEnum


class DocType(StrEnum):
    POLICY = "policy"
    PROCEDURE = "procedure"
    PLAN = "plan"
    CERTIFICATE = "certificate"
    CONTRACT = "contract"
    REPORT = "report"
    RECORD = "record"
    OTHER = "other"


class Classification(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class DocStatus(StrEnum):
    DRAFT = "DRAFT"
    ACTIVE = "ACTIVE"
    ARCHIVED = "ARCHIVED"


# Explicit transitions; ACTIVE needs a clean version (checked by the service).
DOC_TRANSITIONS: dict[DocStatus, frozenset[DocStatus]] = {
    DocStatus.DRAFT: frozenset({DocStatus.ACTIVE, DocStatus.ARCHIVED}),
    DocStatus.ACTIVE: frozenset({DocStatus.ARCHIVED}),
    DocStatus.ARCHIVED: frozenset({DocStatus.ACTIVE}),
}


class ShareStatus(StrEnum):
    PENDING_APPROVAL = "PENDING_APPROVAL"  # restricted: waits for a second administrator
    ACTIVE = "ACTIVE"
    REJECTED = "REJECTED"
    REVOKED = "REVOKED"


OPEN_SHARE = frozenset({ShareStatus.PENDING_APPROVAL, ShareStatus.ACTIVE})


class ReviewStatus(StrEnum):
    ACCEPTED = "accepted"
    OUTDATED = "outdated"
    INSUFFICIENT = "insufficient"


class LinkKind(StrEnum):
    """Evidence targets of a shared version. Risks use the risk register's own sources
    (``SourceKind.DOCUMENT``) so that a risk shows all its evidence in one place."""

    COMPLIANCE = "compliance"  # framework + control_id
    FINDING = "finding"
    VULNERABILITY = "vulnerability"


# Bounds.
TITLE_MIN = 3
TITLE_MAX = 200
TEXT_MAX = 4000
NOTE_MIN = 5
TAGS_MAX = 10
TAG_MAX = 40
# A review or expiry date this close (days) counts as "due" on dashboards and reminders.
DUE_WITHIN_DAYS = 30
REMIND_WITHIN_DAYS = 14


def label(number: int) -> str:
    return f"DOC-{number:03d}"


def clean_tags(tags: list[str] | None) -> list[str] | None:
    """Trimmed, de-duplicated (case-insensitive), bounded; ``None`` when invalid."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in tags or []:
        tag = " ".join(str(raw).split())
        if not tag:
            continue
        if len(tag) > TAG_MAX:
            return None
        if tag.lower() in seen:
            continue
        seen.add(tag.lower())
        out.append(tag)
    if len(out) > TAGS_MAX:
        return None
    return out
