"""A client's risks across audits (Sprint 14, R60)."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import Field

from app.core.audit_domain import AuditStatus
from app.core.client_risks import NOTE_MAX, Change, FollowStatus, FollowUpdateKind, ShareStatus
from app.core.risks import OrgRiskLevel, RiskStatus, Treatment, UpdateStatus
from app.schemas.audits import OrgRef, UserRef
from app.schemas.common import ApiModel
from app.schemas.operations import HistoryOut


class ClientRiskEdit(ApiModel):
    """Only the fields sent are changed."""

    version: int = Field(ge=1)
    owner_user_id: uuid.UUID | None = None
    treatment_plan: str | None = Field(default=None, max_length=8000)
    due_date: date | None = None


class ClientRiskUpdateIn(ApiModel):
    version: int = Field(ge=1)
    kind: FollowUpdateKind
    body: str = Field(min_length=1, max_length=NOTE_MAX)
    proposed_due_date: date | None = None


class DateDecisionIn(ApiModel):
    version: int = Field(ge=1)
    decision: Literal["apply", "decline"]
    note: str | None = Field(default=None, max_length=2000)


class MergeIn(ApiModel):
    version: int = Field(ge=1)
    into_id: uuid.UUID


class EntryVersion(ApiModel):
    version: int = Field(ge=1)


class ImportIn(ApiModel):
    audit_id: uuid.UUID


class ShareIn(ApiModel):
    audit_id: uuid.UUID
    entry_ids: list[uuid.UUID] = Field(min_length=1, max_length=200)


class CountOut(ApiModel):
    count: int


class AuditRef(ApiModel):
    id: uuid.UUID
    reference: str
    title: str
    status: AuditStatus
    provider: str


class ImportableOut(ApiModel):
    audit: AuditRef
    completed_at: datetime | None
    risks: int


class ClientRiskOut(ApiModel):
    id: uuid.UUID
    label: str
    title: str
    status: FollowStatus
    level: OrgRiskLevel | None
    assessed_at: datetime | None
    treatment: Treatment | None
    owner: UserRef | None
    owner_active: bool
    due_date: date | None
    overdue: bool
    accepted_until: date | None
    acceptance_expired: bool
    declared_done_at: datetime | None
    proposal_open: bool
    merged_into: str | None  # label of the entry kept
    version: int


class ClientRiskList(ApiModel):
    organization: OrgRef
    manage: bool
    entries: list[ClientRiskOut]
    importable: list[ImportableOut]
    running_audits: list[AuditRef]


class AssessmentOut(ApiModel):
    entry: str
    audit: AuditRef
    risk_id: uuid.UUID
    risk: str
    level: OrgRiskLevel
    inherent_level: OrgRiskLevel
    residual_level: OrgRiskLevel | None
    outcome: RiskStatus
    closed_reason: str | None
    assessed_at: datetime
    methodology_title: dict[str, str]
    methodology_version: int
    change: Change | None
    methodology_changed: bool


class ClientRiskUpdateOut(ApiModel):
    id: uuid.UUID
    kind: FollowUpdateKind
    body: str
    proposed_due_date: date | None
    status: UpdateStatus
    author: UserRef | None
    created_at: datetime
    reviewed_by: UserRef | None
    reviewed_at: datetime | None
    review_note: str | None


class ClientRiskShareOut(ApiModel):
    id: uuid.UUID
    audit: AuditRef
    status: ShareStatus
    shared_by: UserRef | None
    shared_at: datetime
    ended_at: datetime | None


class ClientRiskDetail(ClientRiskOut):
    description: str | None
    threat: str | None
    vulnerability: str | None
    consequence: str | None
    existing_controls: str | None
    treatment_plan: str | None
    manage: bool
    respond: bool  # the caller may record progress
    merged_into_id: uuid.UUID | None
    same_as: list[ClientRiskOut]  # entries marked as this same risk
    owners: list[UserRef]  # who may be made owner; for administrators only
    assessments: list[AssessmentOut]
    updates: list[ClientRiskUpdateOut]
    shares: list[ClientRiskShareOut]
    history: list[HistoryOut]


# --- what an audit's team sees --------------------------------------------------------------


class SeenMethodology(ApiModel):
    title: dict[str, str]
    version: int


class SeenAssessment(ApiModel):
    level: OrgRiskLevel
    outcome: RiskStatus
    assessed_on: date
    change: Change | None
    methodology_changed: bool
    audit_reference: str | None  # only for audits of the same firm
    methodology: SeenMethodology | None


class SeenUpdate(ApiModel):
    kind: FollowUpdateKind
    body: str
    status: UpdateStatus
    proposed_due_date: date | None
    on: date


class SeenEntry(ApiModel):
    label: str
    title: str
    description: str | None
    threat: str | None
    vulnerability: str | None
    consequence: str | None
    existing_controls: str | None
    status: FollowStatus
    treatment: Treatment | None
    treatment_plan: str | None
    owner: str | None
    due_date: date | None
    accepted_until: date | None
    assessments: list[SeenAssessment]
    updates: list[SeenUpdate]


class SharedEntryOut(ApiModel):
    share_id: uuid.UUID
    status: ShareStatus
    shared_at: datetime
    risk_id: uuid.UUID | None
    risk: str | None
    entry: SeenEntry


class OpenRiskRef(ApiModel):
    id: uuid.UUID
    label: str
    title: str
    status: RiskStatus
    level: OrgRiskLevel | None
    owner: str | None
    due_date: date | None


class BeforeCompletionOut(ApiModel):
    register_shared: bool
    open_risks: list[OpenRiskRef]
    unrated: list[OpenRiskRef]
    unused: list[SharedEntryOut]
