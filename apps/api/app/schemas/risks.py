"""Schemas for the organisational risk register (Sprint 09).

A methodology definition is accepted as JSON and validated by
:func:`app.core.risks.validate_methodology` (closed grammar).
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any, Literal

from pydantic import Field

from app.core.risks import (
    AcceptanceStatus,
    MethodologyStatus,
    OrgRiskLevel,
    RegisterStatus,
    RiskStatus,
    SourceKind,
    Treatment,
    UpdateKind,
    UpdateStatus,
)
from app.schemas.audits import UserRef
from app.schemas.client_risks import SeenEntry
from app.schemas.common import ApiModel

ShortText = Field(default=None, max_length=4000)


class MethodologyCreate(ApiModel):
    name: str = Field(min_length=3, max_length=200)
    from_starter: bool = True
    definition: dict[str, Any] | None = None


class MethodologyVersionSave(ApiModel):
    revision: int = Field(ge=1)
    definition: dict[str, Any]


class RevisionIn(ApiModel):
    revision: int = Field(ge=1)


class MethodologyVersionSummary(ApiModel):
    id: uuid.UUID
    number: int
    status: MethodologyStatus
    title: dict[str, str]
    published_at: datetime | None


class MethodologyOut(ApiModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    archived: bool
    created_by: UserRef | None
    created_at: datetime
    versions: list[MethodologyVersionSummary]


class MethodologyVersionOut(ApiModel):
    id: uuid.UUID
    methodology_id: uuid.UUID
    number: int
    status: MethodologyStatus
    revision: int
    definition: dict[str, Any]
    definition_sha256: str | None
    published_at: datetime | None
    published_by: UserRef | None
    retired_at: datetime | None
    created_at: datetime
    updated_at: datetime


class PublishedMethodologyOut(ApiModel):
    id: uuid.UUID
    methodology_id: uuid.UUID
    methodology_name: str
    number: int
    title: dict[str, str]


class RegisterCreate(ApiModel):
    methodology_version_id: uuid.UUID


class VersionIn(ApiModel):
    version: int = Field(ge=1)


class ControlRef(ApiModel):
    framework: str = Field(min_length=1, max_length=32)
    control_id: str = Field(min_length=1, max_length=40)


class RiskFields(ApiModel):
    title: str | None = Field(default=None, min_length=3, max_length=200)
    description: str | None = ShortText
    threat: str | None = ShortText
    vulnerability: str | None = ShortText
    consequence: str | None = ShortText
    categories: list[str] | None = Field(default=None, max_length=12)
    asset_ids: list[uuid.UUID] | None = Field(default=None, max_length=50)
    existing_controls: str | None = ShortText
    control_refs: list[ControlRef] | None = Field(default=None, max_length=30)
    treatment: Treatment | None = None
    treatment_plan: str | None = ShortText
    owner_user_id: uuid.UUID | None = None
    due_date: date | None = None


class RiskCreate(RiskFields):
    title: str = Field(min_length=3, max_length=200)


class RiskUpdate(RiskFields):
    version: int = Field(ge=1)


class RatingIn(ApiModel):
    version: int = Field(ge=1)
    kind: Literal["inherent", "residual"]
    likelihood: int = Field(ge=1, le=5)
    impact: int = Field(ge=1, le=5)
    rationale: str = Field(min_length=1, max_length=2000)


class TransitionIn(ApiModel):
    version: int = Field(ge=1)
    status: RiskStatus
    note: str | None = Field(default=None, max_length=2000)


class SourceIn(ApiModel):
    kind: SourceKind
    source_id: uuid.UUID
    note: str | None = Field(default=None, max_length=1000)


class AcceptanceIn(ApiModel):
    version: int = Field(ge=1)
    justification: str = Field(min_length=1, max_length=4000)
    review_until: date | None = None


class DecisionIn(ApiModel):
    decision: Literal["approve", "reject"]
    note: str | None = Field(default=None, max_length=2000)


class ClientUpdateIn(ApiModel):
    kind: UpdateKind
    body: str = Field(min_length=1, max_length=4000)
    proposed_treatment: Treatment | None = None
    proposed_due_date: date | None = None


class UpdateReviewIn(ApiModel):
    version: int = Field(ge=1)
    decision: Literal["apply", "decline"]
    note: str | None = Field(default=None, max_length=2000)


class RatingOut(ApiModel):
    kind: str
    likelihood: int
    impact: int
    level: OrgRiskLevel
    rationale: str
    rated_by: UserRef | None
    created_at: datetime


class SourceOut(ApiModel):
    id: uuid.UUID
    kind: SourceKind
    source_id: uuid.UUID
    label: str
    note: str | None
    added_by: UserRef | None
    added_at: datetime
    contested: bool = False  # Sprint 11: the source has an open contestation


class AcceptanceOut(ApiModel):
    id: uuid.UUID
    level: OrgRiskLevel
    requires_approval: bool
    justification: str
    review_until: date | None
    status: AcceptanceStatus
    requested_by: UserRef | None
    requested_at: datetime
    decided_by: UserRef | None
    decided_at: datetime | None
    decision_note: str | None


class ClientUpdateOut(ApiModel):
    id: uuid.UUID
    kind: UpdateKind
    body: str
    proposed_treatment: Treatment | None
    proposed_due_date: date | None
    status: UpdateStatus
    author: UserRef | None
    created_at: datetime
    reviewed_by: UserRef | None
    reviewed_at: datetime | None
    review_note: str | None


class Rating(ApiModel):
    likelihood: int
    impact: int
    level: OrgRiskLevel


class RiskOut(ApiModel):
    id: uuid.UUID
    number: int
    label: str
    title: str
    description: str | None
    threat: str | None
    vulnerability: str | None
    consequence: str | None
    categories: list[str]
    asset_ids: list[uuid.UUID]
    existing_controls: str | None
    control_refs: list[ControlRef]
    inherent: Rating | None
    residual: Rating | None
    treatment: Treatment | None
    treatment_plan: str | None
    owner: UserRef | None
    due_date: date | None
    status: RiskStatus
    closed_reason: str | None
    version: int
    created_at: datetime
    updated_at: datetime
    sources: list[SourceOut]
    pending_acceptance: AcceptanceOut | None
    open_proposals: int
    # Sprint 14: this risk assesses again an entry of the client's list.
    origin_id: uuid.UUID | None = None  # for the client only
    origin: SeenEntry | None = None


class RiskDetail(RiskOut):
    ratings: list[RatingOut]
    acceptances: list[AcceptanceOut]
    updates: list[ClientUpdateOut]


class RegisterOut(ApiModel):
    id: uuid.UUID
    status: RegisterStatus
    version: int
    shared_at: datetime | None
    methodology_version: MethodologyVersionOut
    methodology_name: str
    maps: dict[str, Any]
    counts: dict[str, int]
    risks: list[RiskOut]


class SuggestionOut(ApiModel):
    kind: SourceKind
    source_id: uuid.UUID
    label: str
    level: str | None
