"""Schemas for vulnerability intelligence & risk assessment (Sprint 05)."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Literal

from pydantic import EmailStr, Field, field_validator

from app.core.vuln import (
    CvssValidation,
    ExceptionKind,
    ExceptionStatus,
    Exposure,
    FeedSource,
    ImpactLevel,
    MatchClass,
    RemediationPriority,
    RemediationStatus,
    RetestMethod,
    RetestResult,
    RiskLevel,
    SoftwareSource,
    SyncStatus,
    SyncTrigger,
    VulnStatus,
)
from app.schemas.common import ApiModel

_CVE = r"^CVE-\d{4}-\d{4,}$"
Note = Field(min_length=3, max_length=4000)


# ---------------------------------------------------------------------------
# Global intelligence
# ---------------------------------------------------------------------------


class CvssMetricOut(ApiModel):
    version: str
    source: str
    metric_type: str | None
    vector: str | None
    source_base_score: Decimal | None
    source_severity: str | None
    computed_base_score: Decimal | None
    validation: CvssValidation
    validation_detail: str | None
    calculator: str | None


class CpeRangeOut(ApiModel):
    configuration_index: int
    has_conditions: bool
    vulnerable: bool
    criteria: str
    vendor: str
    product: str
    version: str
    version_start_including: str | None
    version_start_excluding: str | None
    version_end_including: str | None
    version_end_excluding: str | None


class HistoryOut(ApiModel):
    at: datetime
    source: FeedSource
    change: str
    previous: dict[str, Any]
    current: dict[str, Any]


class VulnerabilitySummary(ApiModel):
    id: uuid.UUID
    cve_id: str
    description: str | None
    nvd_status: str | None
    published_at: datetime | None
    nvd_last_modified: datetime | None
    cvss_version: str | None
    cvss_base_score: Decimal | None  # None = UNKNOWN (never 0)
    cvss_severity: str | None
    cvss_vector: str | None
    cvss_source: str | None
    cvss_validation: CvssValidation
    kev_listed: bool
    kev_date_added: date | None
    kev_due_date: date | None
    kev_ransomware_use: str | None
    kev_removed_at: datetime | None
    epss_score: Decimal | None
    epss_percentile: Decimal | None
    epss_date: date | None
    nvd_checked_at: datetime | None
    kev_checked_at: datetime | None
    epss_checked_at: datetime | None


class VulnerabilityDetail(VulnerabilitySummary):
    nvd_source_identifier: str | None
    cwes: list[str]
    references: list[dict[str, Any]]
    kev_required_action: str | None
    kev_notes: str | None
    kev_catalog_version: str | None
    epss_model_version: str | None
    nvd_raw_sha256: str | None
    nvd_imported_at: datetime | None
    has_nvd_record: bool
    metrics: list[CvssMetricOut]
    cpe_ranges: list[CpeRangeOut]
    cpe_ranges_total: int
    history: list[HistoryOut]


class FeedRunOut(ApiModel):
    id: uuid.UUID
    source: FeedSource
    trigger: SyncTrigger
    mode: str
    status: SyncStatus
    started_at: datetime
    finished_at: datetime | None
    requests: int
    fetched: int
    created: int
    updated: int
    unchanged: int
    rejected_records: int
    invalid_records: int
    removed: int
    dataset_version: str | None
    error_code: str | None
    # Sprint 05.1: provenance of file imports (file name, SHA-256, size, rows, dates).
    params: dict[str, Any] = {}
    cursor: dict[str, Any] = {}
    triggered_by_user_id: uuid.UUID | None = None


class FeedStatusOut(ApiModel):
    source: FeedSource
    freshness: Literal["fresh", "stale", "never_synced"]
    last_success_at: datetime | None
    dataset_version: str | None
    last_run_status: SyncStatus | None
    last_run_at: datetime | None
    last_error_code: str | None
    scheduled_sync_enabled: bool


class ManualSync(ApiModel):
    source: FeedSource
    mode: Literal["incremental", "cve", "product", "backfill", "catalog", "batch"] | None = None
    cve_id: str | None = Field(default=None, pattern=_CVE)
    virtual_match: str | None = Field(default=None, max_length=300, pattern=r"^cpe:2\.3:[aoh]:")


class ManualSyncAccepted(ApiModel):
    source: FeedSource
    status: Literal["queued"]


class RiskModelOut(ApiModel):
    id: uuid.UUID
    version: int
    name: str
    config: dict[str, Any]
    rationale: str
    is_active: bool
    created_at: datetime
    activated_at: datetime | None


class RiskModelCreate(ApiModel):
    name: str = Field(min_length=3, max_length=120)
    rationale: str = Field(min_length=20, max_length=4000)
    config: dict[str, Any]


# ---------------------------------------------------------------------------
# Asset context and software inventory
# ---------------------------------------------------------------------------


class BusinessContext(ApiModel):
    exposure: Exposure
    operational_impact: ImpactLevel
    financial_impact: ImpactLevel
    availability_impact: ImpactLevel
    data_sensitivity: ImpactLevel
    confidentiality_impact: ImpactLevel
    integrity_impact: ImpactLevel
    continuity_importance: ImpactLevel
    business_context_note: str | None = Field(default=None, max_length=4000)
    justification: str | None = Field(default=None, max_length=2000)


class BusinessContextOut(BusinessContext):
    asset_id: uuid.UUID
    criticality: str
    owner_name: str | None


class CriticalityHistoryOut(ApiModel):
    changed_at: datetime
    changed_by_user_id: uuid.UUID | None
    previous: dict[str, Any]
    current: dict[str, Any]
    justification: str | None


class SoftwareCreate(ApiModel):
    vendor: str | None = Field(default=None, max_length=200)
    product: str = Field(min_length=1, max_length=200)
    version: str | None = Field(default=None, max_length=100)
    cpe: str | None = Field(default=None, max_length=500)
    source: SoftwareSource
    evidence_note: str | None = Field(default=None, max_length=2000)
    technical_evidence_id: uuid.UUID | None = None
    observed_at: datetime | None = None

    @field_validator("version")
    @classmethod
    def _strip(cls, v: str | None) -> str | None:
        return v.strip() or None if isinstance(v, str) else v


class SoftwareUpdate(ApiModel):
    version: str | None = Field(default=None, max_length=100)
    cpe: str | None = Field(default=None, max_length=500)
    evidence_note: str | None = Field(default=None, max_length=2000)
    observed_at: datetime | None = None
    justification: str = Field(min_length=3, max_length=2000)


class SoftwareVerify(ApiModel):
    cpe_verified: bool
    version_verified: bool
    method: str = Field(min_length=3, max_length=2000)


class SoftwareOut(ApiModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    vendor: str | None
    product: str
    version: str | None
    cpe: str | None
    cpe_vendor: str | None
    cpe_product: str | None
    cpe_verified: bool
    source: SoftwareSource
    evidence: dict[str, Any]
    technical_evidence_id: uuid.UUID | None
    observed_at: datetime | None
    verified_at: datetime | None
    retired_at: datetime | None
    created_at: datetime
    # Sprint 05.1 — collected package metadata (null for declared / verified items).
    package_manager: str | None = None
    architecture: str | None = None
    distributor: str | None = None
    source_package: str | None = None
    inventory_collection_id: uuid.UUID | None = None
    retired_reason: str | None = None


class InventoryCollectionOut(ApiModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    asset_id: uuid.UUID
    audit_id: uuid.UUID
    task_id: uuid.UUID
    agent_id: uuid.UUID | None
    agent_version: str | None
    scope_version_id: uuid.UUID
    authorization_id: uuid.UUID
    status: str
    sources: list[dict[str, Any]]
    os_release: dict[str, Any]
    total_packages: int
    received_packages: int
    batches_expected: int
    batches_received: int
    evidence_ids: list[str]
    sha256: str
    error_codes: list[str]
    collected_at: datetime | None
    received_at: datetime
    created_count: int
    updated_count: int
    unchanged_count: int
    retired_count: int


# ---------------------------------------------------------------------------
# Matches & workflow
# ---------------------------------------------------------------------------


class AssessmentOut(ApiModel):
    id: uuid.UUID
    engine_version: str
    risk_model_version: int
    inputs: dict[str, Any]
    missing: list[str]
    factors: list[dict[str, Any]]
    score: Decimal | None
    level: RiskLevel
    confidence: str
    justification: list[dict[str, Any]]
    inputs_sha256: str
    created_at: datetime
    created_by_user_id: uuid.UUID | None
    auditor_note: str | None


class RiskPreviewOut(ApiModel):
    engine_version: str
    risk_model_version: int
    inputs: dict[str, Any]
    missing: list[str]
    factors: list[dict[str, Any]]
    score: Decimal | None
    provisional_score: Decimal | None
    level: RiskLevel
    confidence: str
    justification: list[dict[str, Any]]
    priority: RemediationPriority
    suggested_due_date: str | None


class MatchSummary(ApiModel):
    id: uuid.UUID
    audit_id: uuid.UUID
    asset_id: uuid.UUID
    asset_name: str
    software_id: uuid.UUID
    cve_id: str
    vulnerability_id: uuid.UUID
    match_class: MatchClass
    status: VulnStatus
    product: str
    version: str | None
    version_source: SoftwareSource
    method: str
    confidence: str
    rule_version: str
    needs_review: bool
    needs_review_reason: str | None
    matched_at: datetime
    cvss_base_score: Decimal | None
    cvss_version: str | None
    epss_score: Decimal | None
    kev_listed: bool
    risk_level: RiskLevel | None
    risk_score: Decimal | None
    exception_status: ExceptionStatus | None
    # Sprint 11: the open contestation, and whether this user may open one (hint).
    contestation_id: uuid.UUID | None = None
    contestation_label: str | None = None
    can_contest: bool = False


class EventOut(ApiModel):
    id: uuid.UUID
    at: datetime
    kind: str
    from_status: str | None
    to_status: str | None
    actor_user_id: uuid.UUID | None
    actor_side: str | None
    note: str | None
    details: dict[str, Any]


class RemediationOut(ApiModel):
    id: uuid.UUID
    recommendation: str
    priority: RemediationPriority
    priority_basis: dict[str, Any]
    owner_name: str | None
    owner_email: str | None
    due_date: date | None
    status: RemediationStatus
    declared_fixed_at: datetime | None
    verified_at: datetime | None
    updated_at: datetime


class RetestOut(ApiModel):
    id: uuid.UUID
    method: RetestMethod
    result: RetestResult
    note: str
    technical_evidence_id: uuid.UUID | None
    document_ids: list[str]
    performed_by_user_id: uuid.UUID | None
    performed_at: datetime


class ExceptionOut(ApiModel):
    id: uuid.UUID
    match_id: uuid.UUID
    kind: ExceptionKind
    status: ExceptionStatus
    reason: str
    compensating_controls: str | None
    responsible_name: str
    responsible_email: str | None
    starts_on: date
    expires_on: date
    review_every_days: int
    next_review_on: date
    requested_by_user_id: uuid.UUID | None
    requested_side: str
    approved_by_user_id: uuid.UUID | None
    approved_at: datetime | None
    decision_note: str | None
    closed_at: datetime | None
    created_at: datetime
    cve_id: str | None = None
    asset_name: str | None = None
    # Sprint 05.1: a compensating control counts in risk model v2 only once an auditor
    # verified it (a client statement alone is not verification).
    control_verified_by_user_id: uuid.UUID | None = None
    control_verified_at: datetime | None = None
    control_verification_note: str | None = None


class ControlVerificationIn(ApiModel):
    note: str = Field(min_length=10, max_length=2000)


class CvssContextIn(ApiModel):
    metrics: dict[str, str] = Field(max_length=20)
    justification: str = Field(min_length=10, max_length=4000)


class CvssContextOut(ApiModel):
    id: uuid.UUID
    match_id: uuid.UUID
    metric_id: uuid.UUID | None
    cvss_version: str
    base_vector: str
    base_score_published: Decimal | None
    base_score_computed: Decimal
    supplemental_metrics: dict[str, str]
    full_vector: str
    temporal_score: Decimal | None
    environmental_score: Decimal | None
    calculator: str
    justification: str
    created_at: datetime
    created_by_user_id: uuid.UUID | None
    label: str = "calculated_internally_not_nvd"
    official: bool = False


class DocumentOut(ApiModel):
    id: uuid.UUID
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    description: str | None
    uploaded_side: str
    uploaded_at: datetime
    scan_status: str
    # Sprint 12: when the content was disposed of (the metadata stays).
    disposed_at: datetime | None = None


class LinkedFindingOut(ApiModel):
    id: uuid.UUID
    title: str
    status: str
    severity: str
    cve: str | None
    method: str | None = None


class MatchDetail(MatchSummary):
    evidence: dict[str, Any]
    decision_note: str | None
    decided_at: datetime | None
    vulnerability: VulnerabilitySummary
    events: list[EventOut]
    assessments: list[AssessmentOut]
    remediation: RemediationOut | None
    retests: list[RetestOut]
    exceptions: list[ExceptionOut]
    documents: list[DocumentOut]
    findings: list[LinkedFindingOut]
    suggested_findings: list[LinkedFindingOut]
    permissions: dict[str, bool]


class CorrelationResult(ApiModel):
    evaluated: int
    created: int
    unchanged: int
    flagged: int
    not_affected: int
    rule_version: str


class Decision(ApiModel):
    status: Literal[VulnStatus.CONFIRMED, VulnStatus.FALSE_POSITIVE, VulnStatus.REQUIRES_REVIEW]
    note: str = Note


class NoteIn(ApiModel):
    note: str = Note


class OptionalNote(ApiModel):
    note: str | None = Field(default=None, max_length=4000)


class FindingLink(ApiModel):
    finding_id: uuid.UUID
    note: str | None = Field(default=None, max_length=2000)


class RemediationCreate(ApiModel):
    recommendation: str = Field(min_length=3, max_length=8000)
    priority: RemediationPriority | None = None
    due_date: date | None = None
    owner_name: str | None = Field(default=None, max_length=200)
    owner_email: EmailStr | None = None
    justification: str | None = Field(default=None, max_length=2000)


class RemediationProgress(ApiModel):
    status: Literal[RemediationStatus.IN_PROGRESS, RemediationStatus.DECLARED_FIXED]
    note: str = Note
    declared_fixed_at: datetime | None = None


class RetestCreate(ApiModel):
    result: RetestResult
    method: RetestMethod
    note: str = Note
    technical_evidence_id: uuid.UUID | None = None
    document_ids: list[uuid.UUID] = Field(default_factory=list, max_length=20)


class ExceptionCreate(ApiModel):
    kind: ExceptionKind
    reason: str = Field(min_length=10, max_length=4000)
    compensating_controls: str | None = Field(default=None, max_length=4000)
    responsible_name: str = Field(min_length=2, max_length=200)
    responsible_email: EmailStr | None = None
    starts_on: date
    expires_on: date
    review_every_days: int = Field(default=30, ge=7, le=180)


class ExceptionDecision(ApiModel):
    approve: bool
    note: str = Note


class DashboardOut(ApiModel):
    scope: Literal["audit", "organization"]
    organization_id: uuid.UUID
    audits: int
    total_matches: int
    by_status: dict[str, int]
    by_risk_level: dict[str, int]
    kev_confirmed: int
    review_queue: int
    needs_review: int
    unassessed_confirmed: int
    overdue_remediations: int
    active_exceptions: int
    expiring_exceptions_30d: int
    feeds: list[FeedStatusOut]
    complete: bool
    incomplete_reasons: list[str]
