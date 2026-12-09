"""Domain vocabulary for audit management (Sprint 02).

The status machine is the single source of truth for which audit status changes are
legal; the API validates every transition against :data:`AUDIT_TRANSITIONS` and
additional preconditions (approved scope, valid authorization) in
``app.services.audits``.
"""

from __future__ import annotations

from enum import StrEnum


class AuditStatus(StrEnum):
    DRAFT = "DRAFT"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    IN_PROGRESS = "IN_PROGRESS"
    EVIDENCE_COLLECTION = "EVIDENCE_COLLECTION"
    REVIEW = "REVIEW"
    COMPLETED = "COMPLETED"
    CANCELLED = "CANCELLED"


AUDIT_TRANSITIONS: dict[AuditStatus, frozenset[AuditStatus]] = {
    AuditStatus.DRAFT: frozenset({AuditStatus.PENDING_APPROVAL, AuditStatus.CANCELLED}),
    AuditStatus.PENDING_APPROVAL: frozenset(
        {AuditStatus.APPROVED, AuditStatus.DRAFT, AuditStatus.CANCELLED}
    ),
    AuditStatus.APPROVED: frozenset({AuditStatus.IN_PROGRESS, AuditStatus.CANCELLED}),
    AuditStatus.IN_PROGRESS: frozenset({AuditStatus.EVIDENCE_COLLECTION, AuditStatus.CANCELLED}),
    AuditStatus.EVIDENCE_COLLECTION: frozenset(
        {AuditStatus.REVIEW, AuditStatus.IN_PROGRESS, AuditStatus.CANCELLED}
    ),
    AuditStatus.REVIEW: frozenset(
        {AuditStatus.COMPLETED, AuditStatus.EVIDENCE_COLLECTION, AuditStatus.CANCELLED}
    ),
    AuditStatus.COMPLETED: frozenset(),
    AuditStatus.CANCELLED: frozenset(),
}

# Ordered "happy path" used by the UI progress indicator.
AUDIT_PROGRESS: tuple[AuditStatus, ...] = (
    AuditStatus.DRAFT,
    AuditStatus.PENDING_APPROVAL,
    AuditStatus.APPROVED,
    AuditStatus.IN_PROGRESS,
    AuditStatus.EVIDENCE_COLLECTION,
    AuditStatus.REVIEW,
    AuditStatus.COMPLETED,
)

TERMINAL_STATUSES: frozenset[AuditStatus] = frozenset(
    {AuditStatus.COMPLETED, AuditStatus.CANCELLED}
)

# Statuses in which active technical testing may (subject to the authorization gate)
# take place.
ACTIVE_TESTING_STATUSES: frozenset[AuditStatus] = frozenset(
    {AuditStatus.IN_PROGRESS, AuditStatus.EVIDENCE_COLLECTION}
)


class ScopeStatus(StrEnum):
    DRAFT = "DRAFT"
    SUBMITTED = "SUBMITTED"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    SUPERSEDED = "SUPERSEDED"


OPEN_SCOPE_STATUSES: frozenset[ScopeStatus] = frozenset({ScopeStatus.DRAFT, ScopeStatus.SUBMITTED})


class AuthorizationStatus(StrEnum):
    """Stored status. ``EXPIRED`` / ``NOT_YET_VALID`` are derived at read time."""

    DRAFT = "DRAFT"
    APPROVED = "APPROVED"
    REVOKED = "REVOKED"


class AuthorizationEffectiveStatus(StrEnum):
    DRAFT = "DRAFT"
    NOT_YET_VALID = "NOT_YET_VALID"
    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


class Framework(StrEnum):
    ISO_27001 = "iso_27001"
    ISO_27002 = "iso_27002"
    NIS2 = "nis2"
    GDPR = "gdpr"
    DORA = "dora"
    PCI_DSS = "pci_dss"
    SOC2 = "soc2"
    NIST_CSF = "nist_csf"
    CIS_CONTROLS = "cis_controls"
    OWASP_ASVS = "owasp_asvs"


class AssetType(StrEnum):
    SERVER = "server"
    WORKSTATION = "workstation"
    NETWORK_DEVICE = "network_device"
    WEB_APPLICATION = "web_application"
    API = "api"
    DATABASE = "database"
    CLOUD_SERVICE = "cloud_service"
    DOMAIN = "domain"
    MOBILE_DEVICE = "mobile_device"
    OTHER = "other"


class AssetEnvironment(StrEnum):
    PRODUCTION = "production"
    TEST = "test"
    DEVELOPMENT = "development"


class Criticality(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AssetSource(StrEnum):
    """Who supplied the record. Set by the server from the creator's side, never by input.

    ``technical_discovery`` is reserved for future, authorization-gated scanners and
    cannot be produced through the API in this release.
    """

    CLIENT_DECLARED = "client_declared"
    AUDITOR_DOCUMENTED = "auditor_documented"
    TECHNICAL_DISCOVERY = "technical_discovery"


class VerificationStatus(StrEnum):
    UNVERIFIED = "unverified"
    VERIFIED = "verified"
