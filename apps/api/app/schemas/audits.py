"""Schemas for audits, scope versions and authorizations (Sprint 02)."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import EmailStr, Field, StringConstraints, field_validator, model_validator

from app.core.audit_domain import (
    AuditStatus,
    AuthorizationEffectiveStatus,
    AuthorizationStatus,
    DocumentScanStatus,
    ScopeStatus,
    TeamRole,
)
from app.core.compliance import FRAMEWORK_KEY
from app.core.operations import TeamMemberStatus, TechnicalDomain
from app.core.retention import HoldScope
from app.schemas.common import ApiModel
from app.schemas.validators import (
    clean_list,
    normalize_domain_pattern,
    normalize_network,
)

Text = Field(default=None, max_length=10_000)


class LogActorKind(StrEnum):
    """Who did something, as the reader of the log or of a history may know it."""

    PERSON = "person"
    PLATFORM_ADMIN = "platform_admin"  # never by name to an organisation
    OTHER = "other"  # somebody who is not of this organisation or of its audit firms
    NOBODY = "nobody"  # the platform by itself, an agent, or an unknown visitor


class OrgRef(ApiModel):
    id: uuid.UUID
    name: str


class UserRef(ApiModel):
    id: uuid.UUID
    full_name: str
    email: str


class Page[T](ApiModel):
    items: list[T]
    total: int
    page: int
    page_size: int


# ---------------------------------------------------------------------------
# Provider/client links
# ---------------------------------------------------------------------------


class ClientLinkCreate(ApiModel):
    client_organization_id: uuid.UUID


# ---------------------------------------------------------------------------
# Audits
# ---------------------------------------------------------------------------


def _check_dates(start: date | None, end: date | None) -> None:
    if start and end and end < start:
        raise ValueError("validation.end_before_start")


class AuditCreate(ApiModel):
    provider_organization_id: uuid.UUID
    client_organization_id: uuid.UUID
    title: str = Field(min_length=3, max_length=200)
    description: str | None = Text
    lead_auditor_id: uuid.UUID
    start_date: date | None = None
    end_date: date | None = None

    @model_validator(mode="after")
    def _dates(self) -> AuditCreate:
        _check_dates(self.start_date, self.end_date)
        return self


class AuditUpdate(ApiModel):
    title: str | None = Field(default=None, min_length=3, max_length=200)
    description: str | None = Text
    lead_auditor_id: uuid.UUID | None = None
    start_date: date | None = None
    end_date: date | None = None

    @model_validator(mode="after")
    def _dates(self) -> AuditUpdate:
        _check_dates(self.start_date, self.end_date)
        if "title" in self.model_fields_set and self.title is None:
            raise ValueError("validation.field_required")
        if "lead_auditor_id" in self.model_fields_set and self.lead_auditor_id is None:
            raise ValueError("validation.field_required")
        return self


class AuditTransition(ApiModel):
    to_status: AuditStatus
    reason: str | None = Field(default=None, max_length=2000)


class AuditPermissions(ApiModel):
    manage: bool
    manage_scope: bool
    approve_scope: bool
    manage_authorization: bool
    approve_authorization: bool
    manage_assets: bool
    verify_assets: bool
    manage_team: bool = False
    review: bool = False
    # Sprint 04 — UI hints only; every technical endpoint re-checks server-side.
    technical_execute: bool = False
    technical_stop: bool = False
    technical_consent: bool = False
    review_findings: bool = False
    # Sprint 06 — UI hints only; every report endpoint re-checks server-side.
    manage_reports: bool = False
    assess_compliance: bool = False
    # Sprint 07 — UI hints only; every operations endpoint re-checks server-side.
    manage_tasks: bool = False
    work_tasks: bool = False
    manage_calendar: bool = False
    manage_requests: bool = False
    respond_requests: bool = False
    post_messages: bool = False
    remediate: bool = False
    # Sprint 08 — UI hints only; every questionnaire endpoint re-checks server-side.
    manage_questionnaires: bool = False
    answer_questionnaires: bool = False
    # Sprint 09 — UI hints only; every risk endpoint re-checks server-side.
    manage_risks: bool = False
    approve_risks: bool = False
    respond_risks: bool = False
    # Sprint 10 — UI hints only; every library endpoint re-checks server-side.
    manage_documents: bool = False
    review_documents: bool = False
    # Sprint 11 — UI hints only; every contestation endpoint re-checks server-side.
    contest_findings: bool = False
    respond_contestations: bool = False
    decide_contestations: bool = False


class AuditOut(ApiModel):
    id: uuid.UUID
    reference: str
    title: str
    description: str | None
    status: AuditStatus
    provider_organization: OrgRef
    client_organization: OrgRef
    lead_auditor: UserRef
    start_date: date | None
    end_date: date | None
    status_changed_at: datetime | None
    cancellation_reason: str | None
    created_at: datetime
    updated_at: datetime


class ScopeSummary(ApiModel):
    approved_version: int | None
    open_version: int | None
    open_status: ScopeStatus | None


class AuthorizationSummary(ApiModel):
    total: int
    active_until: date | None


class LegalHoldFlag(ApiModel):
    """That a hold exists, for both sides; never why."""

    label: str
    scope: HoldScope
    since: datetime


class AuditDetail(AuditOut):
    viewer_side: Literal["provider", "client", "platform"]
    permissions: AuditPermissions
    allowed_transitions: list[AuditStatus]
    progress: list[AuditStatus]
    scope: ScopeSummary
    authorization: AuthorizationSummary
    # Sprint 12: active legal holds: nothing of this audit is deleted meanwhile.
    legal_holds: list[LegalHoldFlag] = Field(default_factory=list)


class HistoryItem(ApiModel):
    id: int
    occurred_at: datetime
    action: str
    what: str  # the same in the reader's language
    outcome: str
    actor_kind: LogActorKind
    actor_name: str | None  # as it was at that moment
    actor_name_now: str | None = None  # when it is another one today
    actor_name_unsure: bool = False  # it changed since, and the old one was not kept
    actor_organization: str | None  # when it is another one than the reader's
    actor_email: str | None  # only of the reader's own organisation
    details: dict[str, Any]


class GateCheckOut(ApiModel):
    code: str
    passed: bool


class GateAssetResult(ApiModel):
    asset_id: uuid.UUID
    asset_name: str
    allowed: bool
    failed_checks: list[str]


class GateOut(ApiModel):
    allowed: bool
    checks: list[GateCheckOut]
    scope_version_id: uuid.UUID | None
    authorization_id: uuid.UUID | None
    assets: list[GateAssetResult]
    scanners_available: bool = False


# ---------------------------------------------------------------------------
# Scope
# ---------------------------------------------------------------------------


class ScopeFields(ApiModel):
    objectives: str | None = Text
    systems: list[str] | None = None
    infrastructure: list[str] | None = None
    locations: list[str] | None = None
    networks: list[str] | None = None
    domains: list[str] | None = None
    cloud_services: list[str] | None = None
    exclusions: list[str] | None = None
    limitations: str | None = Text
    methodology: str | None = Text
    # The platform's keys, or the key of a list the audit may use (Sprint 17).
    frameworks: list[Annotated[str, StringConstraints(pattern=FRAMEWORK_KEY)]] | None = Field(
        default=None, max_length=40
    )
    change_summary: str | None = Field(default=None, max_length=2000)

    @field_validator(
        "systems", "infrastructure", "locations", "cloud_services", "exclusions", mode="after"
    )
    @classmethod
    def _lists(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else clean_list(v)

    @field_validator("networks", mode="after")
    @classmethod
    def _networks(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else clean_list([normalize_network(n) for n in v if n.strip()])

    @field_validator("domains", mode="after")
    @classmethod
    def _domains(cls, v: list[str] | None) -> list[str] | None:
        return (
            None if v is None else clean_list([normalize_domain_pattern(d) for d in v if d.strip()])
        )

    @field_validator("frameworks", mode="after")
    @classmethod
    def _frameworks(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else list(dict.fromkeys(v))


class ScopeDecision(ApiModel):
    note: str | None = Field(default=None, max_length=2000)


class ScopeVersionOut(ApiModel):
    id: uuid.UUID
    version: int
    status: ScopeStatus
    objectives: str | None
    systems: list[str]
    infrastructure: list[str]
    locations: list[str]
    networks: list[str]
    domains: list[str]
    cloud_services: list[str]
    exclusions: list[str]
    limitations: str | None
    methodology: str | None
    frameworks: list[str]
    change_summary: str | None
    created_by: UserRef | None
    submitted_by: UserRef | None
    submitted_at: datetime | None
    decided_by: UserRef | None
    decided_at: datetime | None
    decision_note: str | None
    created_at: datetime
    updated_at: datetime


# ---------------------------------------------------------------------------
# Authorizations
# ---------------------------------------------------------------------------


class AuthorizationFields(ApiModel):
    client_signatory_name: str | None = Field(default=None, min_length=2, max_length=200)
    client_signatory_title: str | None = Field(default=None, max_length=200)
    client_signatory_email: EmailStr | None = None
    provider_responsible_user_id: uuid.UUID | None = None
    issued_on: date | None = None
    valid_from: date | None = None
    valid_until: date | None = None
    operational_restrictions: str | None = Text
    notes: str | None = Text
    asset_ids: list[uuid.UUID] | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def _validity(self) -> AuthorizationFields:
        if self.valid_from and self.valid_until and self.valid_until < self.valid_from:
            raise ValueError("validation.end_before_start")
        if self.issued_on and self.valid_until and self.issued_on > self.valid_until:
            raise ValueError("validation.issued_after_validity")
        return self


class AuthorizationCreate(AuthorizationFields):
    scope_version_id: uuid.UUID | None = None
    client_signatory_name: str = Field(min_length=2, max_length=200)
    provider_responsible_user_id: uuid.UUID
    issued_on: date
    valid_from: date
    valid_until: date


class AuthorizationRevoke(ApiModel):
    reason: str = Field(min_length=3, max_length=2000)


class AssetRef(ApiModel):
    id: uuid.UUID
    name: str
    asset_type: str
    ip_address: str | None
    hostname: str | None


class DocumentOut(ApiModel):
    id: uuid.UUID
    version: int
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    uploaded_by: UserRef | None
    uploaded_at: datetime
    # Sprint 03: antivirus result. Only ``clean`` documents can be downloaded.
    scan_status: DocumentScanStatus
    scanned_at: datetime | None
    scan_engine: str | None
    scan_signature: str | None
    # Sprint 12: when the content was disposed of (the metadata stays).
    disposed_at: datetime | None = None


class AuthorizationOut(ApiModel):
    id: uuid.UUID
    version: int
    status: AuthorizationStatus
    effective_status: AuthorizationEffectiveStatus
    scope_version_id: uuid.UUID
    scope_version: int
    client_signatory_name: str
    client_signatory_title: str | None
    client_signatory_email: str | None
    provider_responsible: UserRef
    issued_on: date
    valid_from: date
    valid_until: date
    operational_restrictions: str | None
    notes: str | None
    assets: list[AssetRef]
    documents: list[DocumentOut]
    created_by: UserRef | None
    approved_by: UserRef | None
    submitted_by: UserRef | None = None
    submitted_at: datetime | None = None
    approved_at: datetime | None
    revoked_by: UserRef | None
    revoked_at: datetime | None
    revocation_reason: str | None
    created_at: datetime


# ---------------------------------------------------------------------------
# Audit team (Sprint 03)
# ---------------------------------------------------------------------------

# The lead auditor role is set only through the audit's ``lead_auditor_id``.
AssignableTeamRole = Literal[
    TeamRole.AUDITOR,
    TeamRole.TECHNICAL_SPECIALIST,
    TeamRole.COMPLIANCE_SPECIALIST,
    TeamRole.REVIEWER,
    TeamRole.OBSERVER,
]


class _TeamAssignment(ApiModel):
    # Sprint 07: responsibilities, technical domains and assignment period.
    responsibilities: str | None = Field(default=None, max_length=4000)
    domains: list[TechnicalDomain] | None = Field(default=None, max_length=11)
    starts_on: date | None = None
    ends_on: date | None = None

    @model_validator(mode="after")
    def _period(self) -> _TeamAssignment:
        _check_dates(self.starts_on, self.ends_on)
        return self


class TeamMemberCreate(_TeamAssignment):
    user_id: uuid.UUID
    role: AssignableTeamRole


class TeamMemberUpdate(_TeamAssignment):
    role: AssignableTeamRole | None = None


class TeamMemberStatusChange(ApiModel):
    status: TeamMemberStatus
    reason: str = Field(min_length=3, max_length=2000)


class TeamMemberOut(ApiModel):
    id: uuid.UUID
    user: UserRef
    role: TeamRole
    role_label: str = ""
    permissions: list[str]
    added_by: UserRef | None
    created_at: datetime
    responsibilities: str | None = None
    domains: list[str] = []
    starts_on: date | None = None
    ends_on: date | None = None
    status: TeamMemberStatus = TeamMemberStatus.ACTIVE
    status_reason: str | None = None
    status_changed_at: datetime | None = None
    # True when the member's team rights are in force today (active, within period).
    effective: bool = True


class TeamEventOut(ApiModel):
    id: uuid.UUID
    member: UserRef
    action: str
    actor: UserRef | None
    from_status: str | None
    to_status: str | None
    note: str | None
    details: dict[str, Any]
    created_at: datetime
