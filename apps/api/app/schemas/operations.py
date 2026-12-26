"""Schemas for audit operations (Sprint 07): calendar, tasks, client requests, files,
conversations, remediation lifecycle and dashboards."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from pydantic import AwareDatetime, Field, model_validator

from app.core.operations import (
    MAX_MESSAGE_LENGTH,
    CalendarEventKind,
    CalendarEventStatus,
    CalendarVisibility,
    ConversationSubject,
    ReceiptKind,
    RemediationLifecycle,
    RequestKind,
    RequestStatus,
    TaskPriority,
    TaskStatus,
)
from app.schemas.audits import OrgRef, UserRef
from app.schemas.common import ApiModel


class HistoryOut(ApiModel):
    id: uuid.UUID
    action: str
    actor: UserRef | None
    actor_side: str
    from_status: str | None
    to_status: str | None
    note: str | None
    details: dict[str, Any]
    created_at: datetime


# --- calendar -------------------------------------------------------------------------


class CalendarEventCreate(ApiModel):
    kind: CalendarEventKind
    title: str = Field(min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    location: str | None = Field(default=None, max_length=300)
    starts_at: AwareDatetime
    ends_at: AwareDatetime | None = None
    timezone: str = Field(min_length=1, max_length=64)
    visibility: CalendarVisibility = CalendarVisibility.TEAM
    remind_minutes: int | None = Field(default=None, ge=0, le=20160)
    attendee_ids: list[uuid.UUID] = Field(default_factory=list, max_length=50)


class CalendarEventUpdate(ApiModel):
    version: int = Field(ge=1)
    title: str | None = Field(default=None, min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    location: str | None = Field(default=None, max_length=300)
    starts_at: AwareDatetime | None = None
    ends_at: AwareDatetime | None = None
    timezone: str | None = Field(default=None, min_length=1, max_length=64)
    visibility: CalendarVisibility | None = None
    remind_minutes: int | None = Field(default=None, ge=0, le=20160)
    attendee_ids: list[uuid.UUID] | None = Field(default=None, max_length=50)


class CalendarCancel(ApiModel):
    version: int = Field(ge=1)
    reason: str = Field(min_length=3, max_length=2000)


class CalendarEventOut(ApiModel):
    id: uuid.UUID
    audit_id: uuid.UUID
    audit_reference: str
    client_organization_id: uuid.UUID
    kind: CalendarEventKind
    title: str
    description: str | None
    location: str | None
    starts_at: datetime
    ends_at: datetime
    timezone: str
    visibility: CalendarVisibility
    status: CalendarEventStatus
    cancel_reason: str | None
    remind_minutes: int | None
    attendees: list[UserRef]
    version: int
    created_at: datetime
    updated_at: datetime


# --- tasks ----------------------------------------------------------------------------


class TaskCreate(ApiModel):
    title: str = Field(min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=8000)
    assignee_user_id: uuid.UUID | None = None
    priority: TaskPriority = TaskPriority.MEDIUM
    due_date: date | None = None
    client_visible: bool = False
    technical_evidence_id: uuid.UUID | None = None
    document_request_id: uuid.UUID | None = None


class TaskUpdate(ApiModel):
    version: int = Field(ge=1)
    title: str | None = Field(default=None, min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=8000)
    assignee_user_id: uuid.UUID | None = None
    priority: TaskPriority | None = None
    due_date: date | None = None
    client_visible: bool | None = None
    technical_evidence_id: uuid.UUID | None = None
    document_request_id: uuid.UUID | None = None


class TaskTransition(ApiModel):
    version: int = Field(ge=1)
    status: TaskStatus
    note: str | None = Field(default=None, max_length=2000)


class TaskOut(ApiModel):
    id: uuid.UUID
    audit_id: uuid.UUID
    audit_reference: str
    title: str
    description: str | None
    assignee: UserRef | None
    priority: TaskPriority
    due_date: date | None
    overdue: bool
    status: TaskStatus
    status_note: str | None
    client_visible: bool
    technical_evidence_id: uuid.UUID | None
    document_request_id: uuid.UUID | None
    version: int
    created_by: UserRef | None
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None
    allowed_transitions: list[TaskStatus]


# --- client requests ------------------------------------------------------------------


class RequestCreate(ApiModel):
    kind: RequestKind
    title: str = Field(min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=8000)
    due_date: date
    assignee_user_id: uuid.UUID | None = None
    match_id: uuid.UUID | None = None


class RequestRespond(ApiModel):
    version: int = Field(ge=1)
    text: str = Field(min_length=1, max_length=8000)


class RequestVersion(ApiModel):
    version: int = Field(ge=1)


class RequestDecision(ApiModel):
    version: int = Field(ge=1)
    accept: bool
    note: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def _reject_needs_note(self) -> RequestDecision:
        if not self.accept and not (self.note and len(self.note.strip()) >= 3):
            raise ValueError("a rejection needs a reason")
        return self


class RequestReopen(ApiModel):
    version: int = Field(ge=1)
    due_date: date
    note: str | None = Field(default=None, max_length=2000)


class OperationFileOut(ApiModel):
    id: uuid.UUID
    filename: str
    version: int
    supersedes_id: uuid.UUID | None
    content_type: str
    size_bytes: int
    sha256: str
    description: str | None
    uploaded_by: UserRef | None
    uploaded_side: str
    uploaded_at: datetime
    scan_status: str
    attached_message_id: uuid.UUID | None
    # Sprint 12: when the content was disposed of (the metadata stays).
    disposed_at: datetime | None = None


class RequestOut(ApiModel):
    id: uuid.UUID
    audit_id: uuid.UUID
    audit_reference: str
    label: str
    kind: RequestKind
    title: str
    description: str | None
    due_date: date
    overdue: bool
    status: RequestStatus
    assignee: UserRef | None
    match_id: uuid.UUID | None
    response_text: str | None
    responded_at: datetime | None
    responded_by: UserRef | None
    decision_note: str | None
    decided_at: datetime | None
    decided_by: UserRef | None
    version: int
    created_by: UserRef | None
    created_at: datetime
    files: list[OperationFileOut]


# --- conversations --------------------------------------------------------------------


class ConversationOpen(ApiModel):
    subject_type: ConversationSubject
    subject_id: uuid.UUID
    title: str = Field(min_length=3, max_length=200)
    internal: bool = False


class MessageCreate(ApiModel):
    body: str = Field(min_length=1, max_length=MAX_MESSAGE_LENGTH)
    attachment_ids: list[uuid.UUID] = Field(default_factory=list, max_length=10)
    requires_ack: bool = False


class ReceiptCreate(ApiModel):
    kind: ReceiptKind


class ReceiptOut(ApiModel):
    user: UserRef | None
    kind: ReceiptKind
    created_at: datetime


class MessageOut(ApiModel):
    id: uuid.UUID
    author: UserRef | None
    author_side: str
    body: str
    attachments: list[OperationFileOut]
    requires_ack: bool
    created_at: datetime
    receipts: list[ReceiptOut]


class ConversationOut(ApiModel):
    id: uuid.UUID
    audit_id: uuid.UUID
    subject_type: ConversationSubject
    subject_id: uuid.UUID
    title: str
    internal: bool
    created_at: datetime
    last_message_at: datetime | None
    unread: int


# --- remediation lifecycle ------------------------------------------------------------


class RemediationPlan(ApiModel):
    measure: str = Field(min_length=3, max_length=4000)
    owner_user_id: uuid.UUID | None = None
    due_date: date | None = None


class RetestRequest(ApiModel):
    note: str | None = Field(default=None, max_length=2000)


class RemediationLifecycleOut(ApiModel):
    id: uuid.UUID
    match_id: uuid.UUID
    lifecycle_status: RemediationLifecycle
    status: str
    measure: str | None
    owner: UserRef | None
    priority: str
    due_date: date | None
    overdue: bool
    retest_requested_at: datetime | None
    history: list[HistoryOut]


# --- dashboards -----------------------------------------------------------------------


class Counter(ApiModel):
    key: str
    value: int


class DashboardOut(ApiModel):
    role: str
    generated_at: datetime
    counters: list[Counter]
    items: dict[str, list[dict[str, Any]]]
    limitations: list[str] = Field(default_factory=list)


class SubjectOption(ApiModel):
    id: uuid.UUID
    label: str


class CalendarFiltersOut(ApiModel):
    auditors: list[UserRef]
    clients: list[OrgRef]


class EmailDeliveryOut(ApiModel):
    email_delivery: str  # available / unavailable
