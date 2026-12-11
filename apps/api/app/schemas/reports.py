"""Schemas for audit reporting and compliance assessments (Sprint 06)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from app.core.reports import (
    MAX_JUSTIFICATION,
    MAX_TEXT,
    ComplianceStatus,
    ItemDecision,
    ReportKind,
    ReportLanguage,
    SignatureStatus,
    VersionStatus,
)
from app.schemas.common import ApiModel

Text = Field(default=None, max_length=MAX_TEXT)
Justification = Field(min_length=10, max_length=MAX_JUSTIFICATION)


class ReportCreate(ApiModel):
    kind: ReportKind


class VersionCreate(ApiModel):
    language: ReportLanguage = ReportLanguage.RO
    # None: every section of the template. Mandatory sections are always kept.
    sections: list[str] | None = Field(default=None, max_length=40)
    reason: str | None = Field(default=None, min_length=3, max_length=2000)


class VersionEdit(ApiModel):
    executive_summary: str | None = Text
    auditor_conclusion: str | None = Text
    recommendations: str | None = Text
    limitations_note: str | None = Text


class TransitionIn(ApiModel):
    action: Literal["submit", "complete_review", "return", "approve", "publish"]
    note: str | None = Field(default=None, max_length=4000)


class DecisionIn(ApiModel):
    item_type: Literal["finding", "vulnerability", "evidence"]
    item_id: uuid.UUID
    decision: ItemDecision
    justification: str = Justification


class UserRefOut(ApiModel):
    id: uuid.UUID
    full_name: str


class EventOut(ApiModel):
    id: uuid.UUID
    kind: str
    from_status: str | None
    to_status: str | None
    actor: UserRefOut | None
    note: str | None
    details: dict[str, Any]
    at: datetime


class DecisionOut(ApiModel):
    id: uuid.UUID
    item_type: str
    item_id: uuid.UUID
    decision: ItemDecision
    justification: str
    source_status: str
    decided_by: UserRefOut | None
    decided_at: datetime


class SignatureOut(ApiModel):
    id: uuid.UUID
    provider: str
    provider_version: str
    status: SignatureStatus
    artifact_sha256: str
    signature_algorithm: str | None
    certificate: dict[str, Any]
    qualified: bool
    legal_effect: str
    error_code: str | None
    requested_at: datetime
    completed_at: datetime | None


class VersionSummary(ApiModel):
    id: uuid.UUID
    report_id: uuid.UUID
    number: int
    status: VersionStatus
    language: ReportLanguage
    template_key: str
    template_version: int
    risk_model_version: int | None
    snapshot_sha256: str
    generated_at: datetime
    generated_by: UserRefOut | None
    previous_version_id: uuid.UUID | None
    reason: str | None
    approved_by: UserRefOut | None
    approved_at: datetime | None
    published_at: datetime | None
    artifact_pdf_sha256: str | None
    artifact_html_sha256: str | None
    artifact_pdf_size: int | None


class VersionDetail(VersionSummary):
    sections: list[str]
    available_sections: list[str]
    mandatory_sections: list[str]
    dataset: dict[str, Any]
    executive_summary: str | None
    auditor_conclusion: str | None
    recommendations: str | None
    limitations_note: str | None
    submitted_by: UserRefOut | None
    auditor_reviewed_by: UserRefOut | None
    undecided_items: int
    allowed_actions: list[str]
    events: list[EventOut]
    decisions: list[DecisionOut]
    signatures: list[SignatureOut]


class ReportOut(ApiModel):
    id: uuid.UUID
    audit_id: uuid.UUID
    kind: ReportKind
    created_at: datetime
    created_by: UserRefOut | None
    latest: VersionSummary | None
    versions: int
    # Sections of the current template for this kind (mandatory ones cannot be removed).
    available_sections: list[str]
    mandatory_sections: list[str]


class ReviewItem(ApiModel):
    item_type: str
    id: str
    label: str
    status: str
    category: str
    detail: dict[str, Any]
    decision: dict[str, Any] | None


class VerifyOut(ApiModel):
    snapshot_hash_ok: bool
    final: bool
    artifacts_stored_ok: bool | None
    reproducible: bool | None
    signature_ok: bool | None


class SignatureProviderOut(ApiModel):
    available: bool
    provider: str | None
    qualified: bool
    legal_effect: str | None


class DashboardOut(ApiModel):
    in_work: int
    in_review: int
    approved: int
    signed: int
    published: int
    signature: SignatureProviderOut


# --- compliance ---------------------------------------------------------------------------


class Ref(ApiModel):
    type: Literal["evidence", "finding", "vulnerability", "document"]
    id: uuid.UUID


class AssessmentIn(ApiModel):
    framework: str = Field(min_length=2, max_length=32)
    control_id: str = Field(min_length=1, max_length=40)
    applicable: bool = True
    status: ComplianceStatus
    justification: str = Justification
    recommendation: str | None = Field(default=None, max_length=MAX_JUSTIFICATION)
    evidence_refs: list[Ref] = Field(default_factory=list, max_length=50)
    finding_refs: list[Ref] = Field(default_factory=list, max_length=50)


class AssessmentOut(ApiModel):
    id: uuid.UUID
    catalog_version: str
    framework: str
    framework_version: str
    control_id: str
    applicable: bool
    status: ComplianceStatus
    justification: str
    recommendation: str | None
    evidence_refs: list[dict[str, str]]
    finding_refs: list[dict[str, str]]
    assessed_by: UserRefOut | None
    assessed_at: datetime
