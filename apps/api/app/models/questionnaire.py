"""Questionnaires (Sprint 08): versioned templates, audit questionnaires, answers.

* ``questionnaire_templates`` belong to a provider organisation;
  ``questionnaire_template_versions`` hold the definition (sections, questions,
  conditions, control mappings) as validated JSON. A version that is not DRAFT is frozen
  by a trigger: its definition, number and hash can never change; the only allowed
  change is PUBLISHED -> RETIRED.
* ``questionnaire_control_links`` index question -> control (framework, control id) for
  published versions; append-only.
* ``audit_questionnaires`` reference one exact published version; ``questionnaire_answers``
  hold the client's current answer per question (one row per question, versioned for
  optimistic concurrency) and the auditor's review; ``questionnaire_events`` is the
  append-only history of every change (answers included).

Tenant consistency is enforced by composite foreign keys: an answer can only belong to a
questionnaire of the same audit and client organisation, a version only to a template of
the same provider organisation.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.questionnaires import AnswerReview, QuestionnaireStatus, TemplateVersionStatus
from app.db.base import Base, Timestamps, UUIDPrimaryKey, utcnow
from app.models.operations import _audit_fk, _History, _idempotency_index
from app.models.organization import _enum


class QuestionnaireTemplate(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "questionnaire_templates"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", name="uq_questionnaire_templates_id_org"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)  # internal name
    archived: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class QuestionnaireTemplateVersion(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "questionnaire_template_versions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["template_id", "organization_id"],
            ["questionnaire_templates.id", "questionnaire_templates.organization_id"],
            name="fk_questionnaire_versions_template_org",
            ondelete="CASCADE",
        ),
        UniqueConstraint("template_id", "number", name="uq_questionnaire_versions_number"),
        CheckConstraint("number >= 1", name="number_positive"),
        CheckConstraint("revision >= 1", name="revision_positive"),
        CheckConstraint(
            "(status = 'DRAFT') = (definition_sha256 IS NULL)", name="hash_when_published"
        ),
        Index(
            "uq_questionnaire_versions_one_draft",
            "template_id",
            unique=True,
            postgresql_where=text("status = 'DRAFT'"),
        ),
    )

    template_id: Mapped[uuid.UUID] = mapped_column(nullable=False, index=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[TemplateVersionStatus] = mapped_column(
        _enum(TemplateVersionStatus, "questionnaire_version_status"),
        default=TemplateVersionStatus.DRAFT,
        nullable=False,
    )
    definition: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    definition_sha256: Mapped[str | None] = mapped_column(String(64))
    # Optimistic concurrency of the draft editor.
    revision: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    published_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class QuestionnaireControlLink(UUIDPrimaryKey, Base):
    """Question -> compliance control, for published versions (identifiers only)."""

    __tablename__ = "questionnaire_control_links"
    __table_args__ = (
        UniqueConstraint(
            "version_id", "question_key", "framework", "control_id", name="uq_questionnaire_link"
        ),
        Index("ix_questionnaire_links_control", "organization_id", "framework", "control_id"),
    )

    version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("questionnaire_template_versions.id", ondelete="CASCADE"), nullable=False
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    question_key: Mapped[str] = mapped_column(String(40), nullable=False)
    framework: Mapped[str] = mapped_column(String(32), nullable=False)
    control_id: Mapped[str] = mapped_column(String(40), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


class QuestionnaireTemplateEvent(_History, Base):
    __tablename__ = "questionnaire_template_events"
    __table_args__ = (Index("ix_questionnaire_template_events", "template_id", "created_at"),)

    template_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("questionnaire_templates.id", ondelete="CASCADE"), nullable=False
    )
    version_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("questionnaire_template_versions.id", ondelete="CASCADE")
    )


class AuditQuestionnaire(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "audit_questionnaires"
    __table_args__ = (
        _audit_fk("fk_audit_questionnaires_audit_client"),
        UniqueConstraint("audit_id", "number", name="uq_audit_questionnaires_number"),
        UniqueConstraint(
            "id", "audit_id", "client_organization_id", name="uq_audit_questionnaires_tenant"
        ),
        CheckConstraint("version >= 1", name="version_positive"),
        Index("ix_audit_questionnaires_audit_status", "audit_id", "status"),
        Index("ix_audit_questionnaires_client_status", "client_organization_id", "status"),
        _idempotency_index("audit_questionnaires"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    number: Mapped[int] = mapped_column(Integer, nullable=False)  # QST-<n> within the audit
    template_version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("questionnaire_template_versions.id", ondelete="RESTRICT"), nullable=False
    )
    instructions: Mapped[str | None] = mapped_column(Text)
    due_date: Mapped[date] = mapped_column(Date, nullable=False)
    status: Mapped[QuestionnaireStatus] = mapped_column(
        _enum(QuestionnaireStatus, "questionnaire_status"),
        default=QuestionnaireStatus.DRAFT,
        nullable=False,
    )
    assignee_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(String(100))
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    submitted_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    return_note: Mapped[str | None] = mapped_column(Text)
    due_notified_on: Mapped[date | None] = mapped_column(Date)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class QuestionnaireAnswer(UUIDPrimaryKey, Base):
    __tablename__ = "questionnaire_answers"
    __table_args__ = (
        ForeignKeyConstraint(
            ["questionnaire_id", "audit_id", "client_organization_id"],
            [
                "audit_questionnaires.id",
                "audit_questionnaires.audit_id",
                "audit_questionnaires.client_organization_id",
            ],
            name="fk_questionnaire_answers_tenant",
            ondelete="CASCADE",
        ),
        UniqueConstraint("questionnaire_id", "question_key", name="uq_questionnaire_answer"),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint(
            "(review_status IS NULL) = (reviewed_at IS NULL)", name="review_consistent"
        ),
    )

    questionnaire_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    question_key: Mapped[str] = mapped_column(String(40), nullable=False)
    value: Mapped[Any | None] = mapped_column(JSONB)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    answered_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    answered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_status: Mapped[AnswerReview | None] = mapped_column(
        _enum(AnswerReview, "questionnaire_answer_review")
    )
    review_note: Mapped[str | None] = mapped_column(Text)
    reviewed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Clarification request opened from the review (Sprint 07 document request).
    request_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("document_requests.id", ondelete="SET NULL")
    )


class QuestionnaireEvent(_History, Base):
    __tablename__ = "questionnaire_events"
    __table_args__ = (Index("ix_questionnaire_events_q", "questionnaire_id", "created_at"),)

    questionnaire_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audit_questionnaires.id", ondelete="CASCADE"), nullable=False
    )
    question_key: Mapped[str | None] = mapped_column(String(40))
