"""Schemas for data retention, legal hold and disposal (Sprint 12)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import Field

from app.core.retention import (
    HoldScope,
    HoldStatus,
    ItemStatus,
    ListStatus,
    PolicyStatus,
    RetentionClass,
)
from app.schemas.audits import OrgRef, UserRef
from app.schemas.common import ApiModel
from app.schemas.operations import HistoryOut

# The service enforces the exact limits with translated messages.
Text = Field(max_length=5000)
OptionalText = Field(default=None, max_length=5000)
Version = Field(ge=1)


class PolicyIn(ApiModel):
    periods: dict[RetentionClass, int]
    note: str | None = OptionalText


class PolicyUpdate(PolicyIn):
    version: int = Version


class VersionedAction(ApiModel):
    version: int = Version
    note: str | None = OptionalText


class HoldCreate(ApiModel):
    scope: HoldScope
    target_id: uuid.UUID
    reason: str = Text
    case_reference: str | None = Field(default=None, max_length=500)


class ItemsIn(ApiModel):
    version: int = Version
    item_ids: list[uuid.UUID] = Field(min_length=1, max_length=2000)
    excluded: bool
    note: str | None = OptionalText


class PolicyOut(ApiModel):
    id: uuid.UUID
    number: int
    status: PolicyStatus
    periods: dict[RetentionClass, int]
    note: str | None
    author: UserRef | None
    created_at: datetime
    approved_by: UserRef | None
    approved_at: datetime | None
    replaced_at: datetime | None
    version: int
    can_approve: bool


class PeriodRule(ApiModel):
    kind: RetentionClass
    minimum: int
    maximum: int
    example: int


class DueCount(ApiModel):
    kind: RetentionClass
    eligible: int
    held: int


class HoldOut(ApiModel):
    id: uuid.UUID
    label: str
    scope: HoldScope
    status: HoldStatus
    subject: str
    client: str
    audit_id: uuid.UUID | None
    reason: str
    case_reference: str | None
    placed_by: UserRef | None
    placed_at: datetime
    release_requested_by: UserRef | None
    release_requested_at: datetime | None
    release_note: str | None
    released_by: UserRef | None
    released_at: datetime | None
    version: int
    can_release: bool


class ListSummary(ApiModel):
    id: uuid.UUID
    label: str
    status: ListStatus
    created_at: datetime
    created_by: UserRef | None
    submitted_by: UserRef | None
    submitted_at: datetime | None
    decided_by: UserRef | None
    decided_at: datetime | None
    decision_note: str | None
    completed_at: datetime | None
    counts: dict[ItemStatus, int]
    version: int


class ItemOut(ApiModel):
    id: uuid.UUID
    kind: RetentionClass
    label: str
    client: str
    audit_id: uuid.UUID
    audit_reference: str
    size_bytes: int
    sha256: str
    stored_at: datetime
    period_from: datetime
    eligible_at: datetime
    status: ItemStatus
    note: str | None
    error: str | None
    attempts: int
    disposed_at: datetime | None
    held: bool  # a hold placed since: the file is kept when the list runs


class ListDetail(ListSummary):
    policy_number: int
    can_decide: bool
    items: list[ItemOut]
    history: list[HistoryOut]


class AuditChoice(ApiModel):
    id: uuid.UUID
    reference: str
    title: str
    client: str


class RetentionOverview(ApiModel):
    organization: OrgRef
    rules: list[PeriodRule]
    # Files keep at least this many days, whatever the policy (platform setting).
    minimum_days: int
    # Fewer than two: nothing can be approved, disposed of or released.
    approvers: int
    policies: list[PolicyOut]
    due: list[DueCount]
    holds: list[HoldOut]
    lists: list[ListSummary]
    clients: list[OrgRef]
    audits: list[AuditChoice]


class ClientPolicyOut(ApiModel):
    provider: OrgRef
    approved_at: datetime | None
    periods: dict[RetentionClass, int] | None


class ClientHoldOut(ApiModel):
    """That the hold exists; the reason stays with the provider."""

    label: str
    provider: str
    scope: HoldScope
    subject: str
    audit_id: uuid.UUID | None
    since: datetime


class UpcomingOut(ApiModel):
    provider: str
    kind: RetentionClass
    label: str | None  # null: an internal file of the audit team
    audit_id: uuid.UUID
    audit_reference: str
    size_bytes: int
    eligible_at: datetime
    held: bool


class ClientListOut(ApiModel):
    id: uuid.UUID
    label: str
    provider: str
    approved_at: datetime | None
    files: int


class ClientRetentionOut(ApiModel):
    organization: OrgRef
    policies: list[ClientPolicyOut]
    holds: list[ClientHoldOut]
    upcoming: list[UpcomingOut]
    upcoming_total: int
    disposals: list[ClientListOut]
