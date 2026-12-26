"""Schemas for questionnaires (Sprint 08).

A template definition is accepted as JSON and validated by
:func:`app.core.questionnaires.validate_definition` (the closed grammar), so the
schema here only bounds its size.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from pydantic import Field

from app.core.questionnaires import AnswerReview, QuestionnaireStatus, TemplateVersionStatus
from app.schemas.audits import UserRef
from app.schemas.common import ApiModel


class TemplateCreate(ApiModel):
    name: str = Field(min_length=3, max_length=200)
    from_starter: bool = False
    definition: dict[str, Any] | None = None


class TemplateVersionSave(ApiModel):
    revision: int = Field(ge=1)
    definition: dict[str, Any]


class RevisionIn(ApiModel):
    revision: int = Field(ge=1)


class TemplateVersionOut(ApiModel):
    id: uuid.UUID
    template_id: uuid.UUID
    number: int
    status: TemplateVersionStatus
    revision: int
    definition: dict[str, Any]
    definition_sha256: str | None
    published_at: datetime | None
    published_by: UserRef | None
    retired_at: datetime | None
    created_at: datetime
    updated_at: datetime


class TemplateOut(ApiModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    archived: bool
    created_by: UserRef | None
    created_at: datetime
    versions: list[TemplateVersionSummary]


class TemplateVersionSummary(ApiModel):
    id: uuid.UUID
    number: int
    status: TemplateVersionStatus
    title: dict[str, str]
    questions: int
    published_at: datetime | None


class PublishedVersionOut(ApiModel):
    """A version that can be sent to an audit (picker)."""

    id: uuid.UUID
    template_id: uuid.UUID
    template_name: str
    number: int
    title: dict[str, str]
    questions: int


class QuestionnaireCreate(ApiModel):
    template_version_id: uuid.UUID
    due_date: date
    assignee_user_id: uuid.UUID | None = None
    instructions: str | None = Field(default=None, max_length=4000)
    send: bool = False


class QuestionnaireUpdate(ApiModel):
    version: int = Field(ge=1)
    due_date: date | None = None
    assignee_user_id: uuid.UUID | None = None
    clear_assignee: bool = False
    instructions: str | None = Field(default=None, max_length=4000)


class QuestionnaireVersionIn(ApiModel):
    version: int = Field(ge=1)


class QuestionnaireNoteIn(ApiModel):
    version: int = Field(ge=1)
    note: str = Field(min_length=5, max_length=4000)


class AnswerIn(ApiModel):
    # Version of the answer being replaced (0 / omitted for a first answer).
    version: int | None = Field(default=None, ge=0)
    value: Any = None


class ReviewIn(ApiModel):
    version: int = Field(ge=1)  # answer version
    decision: AnswerReview
    note: str | None = Field(default=None, max_length=4000)
    open_request: bool = False
    request_due_date: date | None = None


class AnswerFileOut(ApiModel):
    id: uuid.UUID
    filename: str
    version: int
    size_bytes: int
    sha256: str
    scan_status: str
    uploaded_by: UserRef | None
    uploaded_at: datetime
    # Sprint 12: when the content was disposed of (the metadata stays).
    disposed_at: datetime | None = None


class AnswerOut(ApiModel):
    question_key: str
    visible: bool
    answered: bool
    value: Any
    version: int
    answered_by: UserRef | None
    answered_at: datetime | None
    # Provider side: always; client side: only "clarification needed" with its note.
    review_status: AnswerReview | None
    review_note: str | None
    reviewed_by: UserRef | None
    reviewed_at: datetime | None
    request_id: uuid.UUID | None
    files: list[AnswerFileOut]


class QuestionnaireSummary(ApiModel):
    id: uuid.UUID
    number: int
    label: str
    title: dict[str, str]
    template_version_id: uuid.UUID
    template_version_number: int
    status: QuestionnaireStatus
    due_date: date
    overdue: bool
    assignee: UserRef | None
    version: int
    questions: int
    answered: int
    to_review: int
    clarifications: int
    sent_at: datetime | None
    submitted_at: datetime | None
    completed_at: datetime | None
    created_at: datetime


class QuestionnaireOut(QuestionnaireSummary):
    instructions: str | None
    return_note: str | None
    definition: dict[str, Any]
    definition_sha256: str | None
    missing_required: list[str]
    answers: list[AnswerOut]


class AnswerSaved(ApiModel):
    answer: AnswerOut
    cleared: list[str]
    questionnaire_status: QuestionnaireStatus
    questionnaire_version: int


class LinkedFileOut(ApiModel):
    id: uuid.UUID
    filename: str
    sha256: str
    scan_status: str


class LinkedAnswerOut(ApiModel):
    questionnaire_id: uuid.UUID
    questionnaire: str
    questionnaire_status: QuestionnaireStatus
    question_key: str
    question_type: str
    text: dict[str, str]
    options: list[dict[str, Any]] | None
    value: Any
    answered: bool
    review_status: AnswerReview | None
    review_note: str | None
    files: list[LinkedFileOut]


class ControlCountOut(ApiModel):
    framework: str
    control_id: str
    answers: int


TemplateOut.model_rebuild()
