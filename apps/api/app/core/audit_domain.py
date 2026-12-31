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
    OWASP_TOP10 = "owasp_top10"  # Sprint 06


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


# ---------------------------------------------------------------------------
# Sprint 03 — audit teams, notifications, ownership verification, account tokens
# ---------------------------------------------------------------------------


class TeamRole(StrEnum):
    LEAD_AUDITOR = "lead_auditor"
    AUDITOR = "auditor"
    TECHNICAL_SPECIALIST = "technical_specialist"
    COMPLIANCE_SPECIALIST = "compliance_specialist"
    REVIEWER = "reviewer"
    OBSERVER = "observer"


class DocumentScanStatus(StrEnum):
    PENDING = "pending"
    CLEAN = "clean"
    INFECTED = "infected"
    ERROR = "error"


class NotificationKind(StrEnum):
    AUDIT_ASSIGNED = "audit_assigned"
    SCOPE_SUBMITTED = "scope_submitted"
    SCOPE_APPROVED = "scope_approved"
    SCOPE_REJECTED = "scope_rejected"
    AUTHORIZATION_SUBMITTED = "authorization_submitted"
    AUTHORIZATION_APPROVED = "authorization_approved"
    AUTHORIZATION_REVOKED = "authorization_revoked"
    AUTHORIZATION_EXPIRING = "authorization_expiring"
    DOCUMENT_INFECTED = "document_infected"
    AUDIT_STATUS_CHANGED = "audit_status_changed"
    # Sprint 05 — vulnerability workflow.
    VULN_REMEDIATION_REQUIRED = "vuln_remediation_required"
    VULN_READY_FOR_RETEST = "vuln_ready_for_retest"
    VULN_EXCEPTION_REQUESTED = "vuln_exception_requested"
    VULN_EXCEPTION_EXPIRED = "vuln_exception_expired"
    VULN_EXCEPTION_REVIEW_DUE = "vuln_exception_review_due"
    # Sprint 07 — audit operations.
    TASK_ASSIGNED = "task_assigned"
    DEADLINE_APPROACHING = "deadline_approaching"
    DOCUMENT_REQUESTED = "document_requested"
    DOCUMENT_RECEIVED = "document_received"
    EVIDENCE_REJECTED = "evidence_rejected"
    FINDING_CONFIRMED = "finding_confirmed"
    REMEDIATION_OVERDUE = "remediation_overdue"
    RETEST_REQUIRED = "retest_required"
    REPORT_READY = "report_ready"
    APPROVAL_REQUIRED = "approval_required"
    MESSAGE_RECEIVED = "message_received"
    MEETING_SCHEDULED = "meeting_scheduled"
    MEETING_CANCELLED = "meeting_cancelled"
    # Sprint 08 — questionnaires.
    QUESTIONNAIRE_SENT = "questionnaire_sent"
    QUESTIONNAIRE_SUBMITTED = "questionnaire_submitted"
    QUESTIONNAIRE_RETURNED = "questionnaire_returned"
    QUESTIONNAIRE_COMPLETED = "questionnaire_completed"
    # Sprint 09 — organisational risk register.
    RISK_REGISTER_SHARED = "risk_register_shared"
    RISK_ACCEPTANCE_REQUESTED = "risk_acceptance_requested"
    RISK_ACCEPTANCE_DECIDED = "risk_acceptance_decided"
    RISK_UPDATE_SUBMITTED = "risk_update_submitted"
    RISK_TREATMENT_DUE = "risk_treatment_due"
    # Sprint 10 — client document library.
    DOCUMENT_SHARED = "document_shared"
    DOCUMENT_SHARE_APPROVAL = "document_share_approval"
    DOCUMENT_SHARE_DECIDED = "document_share_decided"
    DOCUMENT_REVIEW_DUE = "document_review_due"
    DOCUMENT_EXPIRING = "document_expiring"
    DOCUMENT_SHARE_EXPIRED = "document_share_expired"
    # Sprint 11 — formal contestation of findings.
    CONTESTATION_OPENED = "contestation_opened"
    CONTESTATION_INFO_REQUESTED = "contestation_info_requested"
    CONTESTATION_INFO_SUPPLIED = "contestation_info_supplied"
    CONTESTATION_RESPONDED = "contestation_responded"
    CONTESTATION_DECIDED = "contestation_decided"
    CONTESTATION_WITHDRAWN = "contestation_withdrawn"
    CONTESTATION_DUE = "contestation_due"
    CONTESTATION_OVERDUE = "contestation_overdue"
    # Sprint 12 — data retention, legal hold and disposal.
    RETENTION_LIST_READY = "retention_list_ready"
    RETENTION_APPROVAL_REQUIRED = "retention_approval_required"
    RETENTION_DISPOSED = "retention_disposed"
    LEGAL_HOLD_PLACED = "legal_hold_placed"
    LEGAL_HOLD_RELEASED = "legal_hold_released"
    # Sprint 13 — single sign-on.
    SSO_APPROVAL_REQUIRED = "sso_approval_required"
    SSO_ACTIVATED = "sso_activated"
    SSO_DISABLED = "sso_disabled"
    SSO_EXPIRING = "sso_expiring"  # domain proof or client secret
    SSO_FAILURES = "sso_failures"
    SSO_RECOVERY_USED = "sso_recovery_used"  # password sign-in where SSO is required
    SSO_LINKED = "sso_linked"  # to the account's owner
    # Sprint 14 — a client's risks across audits.
    CLIENT_RISKS_RECEIVED = "client_risks_received"  # an audit ended with open risks
    CLIENT_RISK_ASSIGNED = "client_risk_assigned"
    CLIENT_RISK_DUE = "client_risk_due"
    CLIENT_RISK_UPDATE = "client_risk_update"  # declared done, or a new date to decide
    CLIENT_RISK_OWNER_MISSING = "client_risk_owner_missing"
    CLIENT_RISKS_SHARED = "client_risks_shared"  # to the lead auditor
    RISK_ACCEPTANCE_EXPIRING = "risk_acceptance_expiring"
    RISK_ACCEPTANCE_EXPIRED = "risk_acceptance_expired"
    # Sprint 16 — a client's problems to fix across audits.
    CLIENT_FIXES_RECEIVED = "client_fixes_received"  # an audit ended with open problems
    CLIENT_FIX_ASSIGNED = "client_fix_assigned"
    CLIENT_FIX_DUE = "client_fix_due"
    CLIENT_FIX_UPDATE = "client_fix_update"  # declared fixed, or a new date to decide
    CLIENT_FIX_OWNER_MISSING = "client_fix_owner_missing"
    CLIENT_FIXES_SHARED = "client_fixes_shared"  # to the lead auditor
    CLIENT_FIX_CHECKED = "client_fix_checked"  # an audit team recorded a verification
    CLIENT_FIX_KEV = "client_fix_kev"  # the vulnerability is now exploited in practice
    CLIENT_FIX_READY = "client_fix_ready"  # to the audit's team: a finding declared fixed
    # Sprint 17 — compliance.
    CONTROL_LIST_OFFERED = "control_list_offered"  # to the lead auditor
    # Sprint 18 — the client's copy of its data, to the client administrators.
    DATA_EXPORT_REQUESTED = "data_export_requested"  # the others, so none is a surprise
    DATA_EXPORT_READY = "data_export_ready"
    DATA_EXPORT_FAILED = "data_export_failed"  # to the person who asked
    RELATIONSHIP_ENDING = "relationship_ending"  # the date on which access ends
    RELATIONSHIP_CONTINUES = "relationship_continues"  # that date was withdrawn
    # Sprint 19 — people who leave. The last three go to the platform administrators.
    WORK_HANDED_OVER = "work_handed_over"  # to the successor
    WORK_WITHOUT_OWNER = "work_without_owner"  # to the people responsible
    PERSON_REMOVAL_REQUESTED = "person_removal_requested"
    PERSON_REMOVAL_PREPARED = "person_removal_prepared"  # waits for a second person
    PERSON_REMOVAL_BLOCKED = "person_removal_blocked"  # its day came, something stands in the way
    # Sprint 20 — events of the security log that deserve a look, to those who read it.
    ADMIN_ADDED = "admin_added"
    MEMBER_MFA_RESET = "member_mfa_reset"  # by a platform administrator
    MEMBER_ACCOUNT_LOCKED = "member_account_locked"
    MANY_DOWNLOADS = "many_downloads"  # by one person in a short time
    # Sprint 21 — a person's own account.
    MEMBER_NAME_CHANGED = "member_name_changed"  # to the organisation's administrators
    MEMBER_EMAIL_CHANGED = "member_email_changed"
    RECOVERY_CODES_LOW = "recovery_codes_low"  # to the person
    PLATFORM_ADMIN_PROPOSED = "platform_admin_proposed"  # the others: one has to decide
    PLATFORM_ADMIN_OFFERED = "platform_admin_offered"  # to the person, to accept
    PLATFORM_ADMIN_CHANGED = "platform_admin_changed"  # somebody has the right, or no longer
    # Sprint 23 — stored files, to the platform administrators.
    STORED_FILES_PROBLEM = "stored_files_problem"  # missing or damaged, or the check stopped


class DomainVerificationStatus(StrEnum):
    PENDING = "pending"  # token issued, TXT record not (yet) found
    VERIFIED = "verified"
    EXPIRED = "expired"  # token expired before verification
    REVOKED = "revoked"


class DomainCheckOutcome(StrEnum):
    VERIFIED = "verified"
    NOT_FOUND = "not_found"  # no TXT record at the challenge name (domain may exist)
    MISMATCH = "mismatch"  # TXT records exist but none carries the token
    ERROR = "error"  # resolver failure / timeout
    EXPIRED = "expired"


class AttestationStatus(StrEnum):
    PENDING = "pending"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    REVOKED = "revoked"


class TokenPurpose(StrEnum):
    PASSWORD_RESET = "password_reset"  # noqa: S105 (a purpose name, not a secret)
    INVITATION = "invitation"


# Sprint 21: told in the application; by e-mail only to those who choose it.
IN_APPLICATION_ONLY: frozenset[NotificationKind] = frozenset(
    {
        NotificationKind.MEMBER_NAME_CHANGED,
        NotificationKind.MEMBER_EMAIL_CHANGED,
        NotificationKind.RECOVERY_CODES_LOW,
    }
)
