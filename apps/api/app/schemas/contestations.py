"""Schemas for the formal contestation of findings (Sprint 11)."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any, Literal

from pydantic import EmailStr, Field, model_validator

from app.core.contestations import (
    ChangeKind,
    ContestStatus,
    Grounds,
    Stage,
    TargetKind,
)
from app.core.technical import Severity
from app.core.vuln import RemediationPriority
from app.schemas.audits import UserRef
from app.schemas.common import ApiModel
from app.schemas.operations import HistoryOut, OperationFileOut

# The service enforces the exact limits with translated messages.
Text = Field(max_length=5000)
OptionalText = Field(default=None, max_length=5000)


class ContestationCreate(ApiModel):
    target_kind: TargetKind
    target_id: uuid.UUID
    grounds: Grounds
    statement: str = Text
    proposed_outcome: str | None = OptionalText


class ContestationNote(ApiModel):
    """Client reply or withdrawal."""

    version: int = Field(ge=1)
    note: str = Text


class EvidenceFromLibrary(ApiModel):
    library_version_id: uuid.UUID


class ContestationRespond(ApiModel):
    version: int = Field(ge=1)
    response: str = Text
    internal_note: str | None = OptionalText


class ContestationExtend(ApiModel):
    version: int = Field(ge=1)
    stage: Stage
    until: date
    note: str = Text


class CompensatingControlIn(ApiModel):
    """The exception request created by an upheld contestation (Sprint 05 rules)."""

    compensating_controls: str = Field(min_length=10, max_length=4000)
    responsible_name: str = Field(min_length=2, max_length=200)
    responsible_email: EmailStr | None = None
    starts_on: date
    expires_on: date
    review_every_days: int = Field(default=30, ge=7, le=180)


class ChangeIn(ApiModel):
    kind: ChangeKind
    severity: Severity | None = None
    priority: RemediationPriority | None = None
    exception: CompensatingControlIn | None = None

    @model_validator(mode="after")
    def _exactly_what_the_kind_needs(self) -> ChangeIn:
        given = {
            "severity": self.severity is not None,
            "priority": self.priority is not None,
            "exception": self.exception is not None,
        }
        for name, present in given.items():
            if present != (self.kind.value == name):
                raise ValueError(f"{name} goes with, and only with, the change '{name}'")
        return self


class ContestationDecide(ApiModel):
    version: int = Field(ge=1)
    outcome: Literal[ContestStatus.UPHELD, ContestStatus.PARTIALLY_UPHELD, ContestStatus.DISMISSED]
    note: str = Text
    internal_note: str | None = OptionalText
    change: ChangeIn | None = None


class ContestationDocumentOut(ApiModel):
    id: uuid.UUID
    share_id: uuid.UUID
    reference: str
    title: str
    version: int
    filename: str
    sha256: str
    classification: str
    share_status: str
    added_at: datetime


class ContestationOut(ApiModel):
    id: uuid.UUID
    audit_id: uuid.UUID
    label: str
    target_kind: TargetKind
    target_id: uuid.UUID
    target_label: str
    target_status: str
    grounds: Grounds
    status: ContestStatus
    created_by: UserRef | None
    created_at: datetime
    response_due_on: date
    decision_due_on: date | None
    overdue: bool
    decided_at: datetime | None
    withdrawn_at: datetime | None
    version: int


class ContestationDetail(ContestationOut):
    statement: str
    proposed_outcome: str | None
    response_extended: bool
    decision_extended: bool
    info_note: str | None
    info_requested_at: datetime | None
    info_reply: str | None
    info_replied_at: datetime | None
    response: str | None
    responded_at: datetime | None
    decision_note: str | None
    change: dict[str, Any] | None
    withdraw_note: str | None
    # Provider side only (null for the client: "the audit team").
    responded_by: UserRef | None
    decided_by: UserRef | None
    response_internal_note: str | None
    decision_internal_note: str | None
    # The item as it is now (null when the client no longer sees it).
    current_status: str | None
    current_level: str | None  # severity of a finding, remediation priority of a match
    files: list[OperationFileOut]
    documents: list[ContestationDocumentOut]
    history: list[HistoryOut]
    allowed_actions: list[str]
    changes: list[ChangeKind]
