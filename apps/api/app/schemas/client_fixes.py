"""A client's problems to fix, across audits (Sprint 16)."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from decimal import Decimal

from pydantic import Field

from app.core.client_fixes import (
    NOTE_MAX,
    FixKind,
    FixResult,
    FixShareStatus,
    FixStatus,
    FixUpdateKind,
)
from app.core.reports import ComplianceStatus
from app.core.risks import UpdateStatus
from app.core.technical import Severity
from app.schemas.audits import OrgRef, UserRef
from app.schemas.client_risks import AuditRef
from app.schemas.common import ApiModel
from app.schemas.operations import HistoryOut, OperationFileOut


class ClientFixEdit(ApiModel):
    """Only the fields sent are changed."""

    version: int = Field(ge=1)
    owner_user_id: uuid.UUID | None = None
    plan: str | None = Field(default=None, max_length=8000)
    due_date: date | None = None
    client_risk_id: uuid.UUID | None = None


class ClientFixUpdateIn(ApiModel):
    version: int = Field(ge=1)
    kind: FixUpdateKind
    body: str = Field(min_length=1, max_length=NOTE_MAX)
    proposed_due_date: date | None = None


class VerificationIn(ApiModel):
    result: FixResult
    note: str = Field(min_length=1, max_length=NOTE_MAX)
    evidence_ids: list[uuid.UUID] = Field(default_factory=list, max_length=20)
    file_ids: list[uuid.UUID] = Field(default_factory=list, max_length=20)
    # Sprint 17: this audit's own conclusion on the control of a non-compliance.
    assessment_id: uuid.UUID | None = None


class ImportableFixes(ApiModel):
    audit: AuditRef
    completed_at: datetime | None
    problems: int


class ClientFixOut(ApiModel):
    id: uuid.UUID
    label: str
    kind: FixKind
    title: str
    rule_id: str | None
    cve: str | None
    kev: bool
    framework: str | None
    control_id: str | None
    conclusion: ComplianceStatus | None  # of a non-compliance, from the latest audit
    target: str
    asset: str | None
    status: FixStatus
    severity: Severity | None  # from the latest audit that found it; null: not assessed
    found_at: datetime
    owner: UserRef | None
    owner_active: bool
    due_date: date | None
    overdue: bool
    accepted_until: date | None
    declared_fixed_at: datetime | None
    verified_at: datetime | None
    proposal_open: bool
    version: int


class ClientFixList(ApiModel):
    organization: OrgRef
    manage: bool
    entries: list[ClientFixOut]
    importable: list[ImportableFixes]
    running_audits: list[AuditRef]


class OccurrenceOut(ApiModel):
    audit: AuditRef
    severity: Severity | None
    conclusion: ComplianceStatus | None
    priority: str | None
    cvss_score: Decimal | None
    kev_listed: bool | None
    owner_name: str | None
    left_as: FixStatus
    concluded_at: datetime
    match_id: uuid.UUID | None  # its page in that audit
    finding_id: uuid.UUID | None


class ClientFixUpdateOut(ApiModel):
    id: uuid.UUID
    kind: FixUpdateKind
    body: str
    proposed_due_date: date | None
    status: UpdateStatus
    author: UserRef | None
    created_at: datetime
    reviewed_by: UserRef | None
    reviewed_at: datetime | None
    review_note: str | None


class VerificationOut(ApiModel):
    id: uuid.UUID
    audit: AuditRef
    result: FixResult
    note: str
    evidence: int  # how many pieces of evidence; the evidence itself stays in the audit
    created_at: datetime


class ClientFixShareOut(ApiModel):
    id: uuid.UUID
    audit: AuditRef
    status: FixShareStatus
    shared_by: UserRef | None
    shared_at: datetime
    ended_at: datetime | None


class RiskRef(ApiModel):
    id: uuid.UUID
    label: str
    title: str


class ClientFixDetail(ClientFixOut):
    recommendation: str | None
    plan: str | None
    cvss_now: Decimal | None
    kev_since: date | None
    manage: bool
    work: bool  # the caller may record progress
    owners: list[UserRef]  # who may be made owner; for administrators only
    risk: RiskRef | None
    risks: list[RiskRef]  # that may be linked; for administrators only
    occurrences: list[OccurrenceOut]
    updates: list[ClientFixUpdateOut]
    verifications: list[VerificationOut]
    files: list[OperationFileOut]
    shares: list[ClientFixShareOut]
    history: list[HistoryOut]


# --- what an audit's team sees --------------------------------------------------------------


class SeenFound(ApiModel):
    severity: Severity | None
    conclusion: ComplianceStatus | None = None
    on: date
    audit_reference: str | None  # only for audits of the same firm


class SeenVerification(ApiModel):
    result: FixResult
    note: str | None  # only for audits of the same firm
    evidence: int
    on: date
    audit_reference: str | None


class SeenFixUpdate(ApiModel):
    kind: FixUpdateKind
    body: str
    status: UpdateStatus
    proposed_due_date: date | None
    on: date


class SeenFile(ApiModel):
    id: uuid.UUID
    filename: str
    size_bytes: int
    scan_status: str
    side: str
    on: date


class SeenFix(ApiModel):
    label: str
    kind: FixKind
    title: str
    rule_id: str | None
    cve: str | None
    kev: bool
    # Absent from what an audit saw before Sprint 17.
    framework: str | None = None
    control_id: str | None = None
    conclusion: ComplianceStatus | None = None
    cvss: Decimal | None
    target: str
    asset: str | None
    severity: Severity | None
    recommendation: str | None
    status: FixStatus
    plan: str | None
    owner: str | None
    due_date: date | None
    found: list[SeenFound]
    verifications: list[SeenVerification]
    updates: list[SeenFixUpdate]
    files: list[SeenFile]
    match_id: uuid.UUID | None


class TeamFixOut(ApiModel):
    entry_id: uuid.UUID
    shared: bool  # false: a problem of this audit itself
    share_status: FixShareStatus | None
    shared_at: datetime | None
    open: bool  # its files can be read and a verification recorded
    use_retest: bool  # verified on the vulnerability's own page
    entry: SeenFix


class ToFixRef(ApiModel):
    kind: FixKind
    title: str
    rule_id: str | None
    target: str
    severity: Severity | None
    status: FixStatus


class FixesBeforeCompletion(ApiModel):
    to_fix: list[ToFixRef]
    unverified: list[TeamFixOut]
