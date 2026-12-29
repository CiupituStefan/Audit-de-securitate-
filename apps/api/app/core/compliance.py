"""Compliance catalogue domain (Sprint 06.1, R25).

A catalogue is one version of one framework, in one language, from one source. Its
``content_class`` says where the content comes from and who may use it:

* ``OFFICIAL``: published by the standard's owner under terms that allow reuse
  (public-domain NIST publications, EU legal acts, OWASP under its CC licence). Global.
* ``LICENSED``: imported by an organisation (a client, since Sprint 17 also an audit firm)
  from its own licensed copy (e.g. ISO/IEC 27001, CIS Controls). Visible to that
  organisation only, and to an audit that uses it.
* ``CLIENT_PROVIDED``: an organisation's own framework or policy. Per organisation.
* ``INTERNAL_MAPPING``: correspondences between controls written by this platform or
  by an organisation. Never normative; always flagged for specialist interpretation.
* ``PLATFORM_GENERATED``: recommendations written by this platform. Never normative.

For licensed standards the platform itself holds identifiers only: no control title or
text (``text_included = false``, enforced by the database).
"""

from __future__ import annotations

from enum import StrEnum


class ContentClass(StrEnum):
    OFFICIAL = "OFFICIAL"
    LICENSED = "LICENSED"
    CLIENT_PROVIDED = "CLIENT_PROVIDED"
    INTERNAL_MAPPING = "INTERNAL_MAPPING"
    PLATFORM_GENERATED = "PLATFORM_GENERATED"


# Global catalogues (organization_id NULL); the others belong to one organisation.
GLOBAL_CLASSES = frozenset({ContentClass.OFFICIAL, ContentClass.PLATFORM_GENERATED})


class VerificationStatus(StrEnum):
    # The source document was retrieved from the official URL and its SHA-256 recorded;
    # identifiers and titles were checked against it by a person.
    VERIFIED = "VERIFIED"
    # Recorded with its source, but not checked against the official document.
    UNVERIFIED = "UNVERIFIED"
    # Checked and found wrong or outdated: kept for history, not offered for new work.
    REJECTED = "REJECTED"


class Completeness(StrEnum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    IDENTIFIERS_ONLY = "IDENTIFIERS_ONLY"


class ControlKind(StrEnum):
    # A requirement of the source itself ("shall", a legal obligation).
    NORMATIVE = "NORMATIVE"
    # Guidance or an outcome the source recommends, not a requirement.
    RECOMMENDATION = "RECOMMENDATION"
    # Structure (a function, a chapter) without a requirement of its own.
    INFORMATIVE = "INFORMATIVE"


class MappingRelation(StrEnum):
    EQUIVALENT = "EQUIVALENT"
    RELATED = "RELATED"
    SUBSET = "SUBSET"
    SUPERSET = "SUPERSET"


# --- Sprint 17: lists used by an audit, assessments with sources ----------------------------

# The list committed with the platform (``services/reports/compliance_catalog.json``).
BUILTIN = "builtin"
# An assessment's control identifier; longer identifiers cannot be assessed.
CONTROL_ID_MAX = 40
FRAMEWORK_KEY = r"^[a-z0-9_]{2,32}$"


class ListOwner(StrEnum):
    PLATFORM = "platform"
    FIRM = "firm"  # the audit firm's own list
    CLIENT = "client"  # the client's list, offered to the audit


class OfferStatus(StrEnum):
    OFFERED = "OFFERED"
    WITHDRAWN = "WITHDRAWN"  # by the client, before the audit used the list


class AssessmentSourceKind(StrEnum):
    EVIDENCE = "evidence"  # technical evidence of the audit
    DOCUMENT = "document"  # a client document version accepted in review
    ANSWER = "answer"  # a questionnaire answer accepted in review
    OBSERVATION = "observation"  # what the auditor saw or was told, written down


class ObservationMethod(StrEnum):
    INTERVIEW = "interview"
    INSPECTION = "inspection"


class SourceProblem(StrEnum):
    """What happened to a source after the assessment relied on it."""

    REJECTED = "rejected"  # the evidence or the review no longer accepts it
    WITHDRAWN = "withdrawn"  # the client took the document back, the questionnaire ended
    DISPOSED = "disposed"  # the content was deleted under the retention rules
    CHANGED = "changed"  # the client's answer is not the one that was relied on


class Unassessed(StrEnum):
    """Why a framework of the approved scope has no conclusion."""

    NO_LIST = "no_list"
    NOT_ASSESSED = "not_assessed"
