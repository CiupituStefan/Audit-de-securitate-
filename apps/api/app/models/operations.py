"""Audit operations (Sprint 07): team history, calendar, tasks, document requests,
operation files, conversations and remediation history.

Tenant consistency is enforced by the database: every audit-scoped row carries the
audit's client organisation and references the audit through the composite key
``(audits.id, audits.client_organization_id)``, so a row can never point at an audit of
another tenant. History tables (``*_events``, ``calendar_event_history``, ``messages``,
``message_receipts``) are append-only: a trigger blocks UPDATE / DELETE / TRUNCATE and
the runtime role only has SELECT + INSERT on them (``app/db/roles.py``).
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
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

from app.core.audit_domain import DocumentScanStatus
from app.core.operations import (
    CalendarEventKind,
    CalendarEventStatus,
    CalendarVisibility,
    ConversationSubject,
    FileOwnerKind,
    ReceiptKind,
    RequestKind,
    RequestStatus,
    TaskPriority,
    TaskStatus,
)
from app.db.base import Base, Timestamps, UUIDPrimaryKey, utcnow
from app.models.organization import _enum


def _audit_fk(name: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["audit_id", "client_organization_id"],
        ["audits.id", "audits.client_organization_id"],
        name=name,
        ondelete="CASCADE",
    )


def _idempotency_index(table: str) -> Index:
    return Index(
        f"uq_{table}_idempotency",
        "audit_id",
        "created_by_user_id",
        "idempotency_key",
        unique=True,
        postgresql_where=text("idempotency_key IS NOT NULL"),
    )


class _History:
    """Common columns of the append-only history tables."""

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    action: Mapped[str] = mapped_column(String(40), nullable=False)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    actor_side: Mapped[str] = mapped_column(String(10), nullable=False)
    from_status: Mapped[str | None] = mapped_column(String(32))
    to_status: Mapped[str | None] = mapped_column(String(32))
    note: Mapped[str | None] = mapped_column(Text)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


# ---------------------------------------------------------------------------
# Team history
# ---------------------------------------------------------------------------


class AuditTeamEvent(_History, Base):
    """Every team change (add, role, responsibilities, period, status, removal).

    ``member_user_id`` is a plain column (no FK) so the record survives any later change
    of the membership row itself; nothing in the team history is ever rewritten.
    """

    __tablename__ = "audit_team_events"
    __table_args__ = (Index("ix_audit_team_events_audit", "audit_id", "created_at"),)

    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audits.id", ondelete="CASCADE"), nullable=False
    )
    member_user_id: Mapped[uuid.UUID] = mapped_column(nullable=False)


# ---------------------------------------------------------------------------
# Calendar
# ---------------------------------------------------------------------------


class CalendarEvent(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "calendar_events"
    __table_args__ = (
        _audit_fk("fk_calendar_events_audit_client"),
        CheckConstraint("ends_at >= starts_at", name="period_ordered"),
        CheckConstraint(
            "remind_minutes IS NULL OR (remind_minutes >= 0 AND remind_minutes <= 20160)",
            name="remind_bounds",
        ),
        CheckConstraint("version >= 1", name="version_positive"),
        Index("ix_calendar_events_audit_start", "audit_id", "starts_at"),
        Index("ix_calendar_events_client_start", "client_organization_id", "starts_at"),
        Index(
            "ix_calendar_events_reminders",
            "starts_at",
            postgresql_where=text("status = 'scheduled' AND reminded_at IS NULL"),
        ),
        _idempotency_index("calendar_events"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    kind: Mapped[CalendarEventKind] = mapped_column(
        _enum(CalendarEventKind, "calendar_event_kind"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    location: Mapped[str | None] = mapped_column(String(300))
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ends_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    timezone: Mapped[str] = mapped_column(String(64), nullable=False)
    visibility: Mapped[CalendarVisibility] = mapped_column(
        _enum(CalendarVisibility, "calendar_visibility"), nullable=False
    )
    status: Mapped[CalendarEventStatus] = mapped_column(
        _enum(CalendarEventStatus, "calendar_event_status"),
        default=CalendarEventStatus.SCHEDULED,
        nullable=False,
    )
    cancel_reason: Mapped[str | None] = mapped_column(Text)
    remind_minutes: Mapped[int | None] = mapped_column(Integer)
    reminded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(String(100))
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    updated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class CalendarAttendee(Base):
    __tablename__ = "calendar_event_attendees"
    __table_args__ = (Index("ix_calendar_attendees_user", "user_id"),)

    event_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("calendar_events.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )


class CalendarEventHistory(_History, Base):
    __tablename__ = "calendar_event_history"
    __table_args__ = (Index("ix_calendar_event_history_event", "event_id", "created_at"),)

    event_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("calendar_events.id", ondelete="CASCADE"), nullable=False
    )


# ---------------------------------------------------------------------------
# Tasks
# ---------------------------------------------------------------------------


class AuditTask(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "audit_tasks"
    __table_args__ = (
        _audit_fk("fk_audit_tasks_audit_client"),
        CheckConstraint("version >= 1", name="version_positive"),
        Index("ix_audit_tasks_audit_status", "audit_id", "status"),
        Index("ix_audit_tasks_assignee_status", "assignee_user_id", "status"),
        Index("ix_audit_tasks_due", "due_date"),
        _idempotency_index("audit_tasks"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    assignee_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    priority: Mapped[TaskPriority] = mapped_column(
        _enum(TaskPriority, "task_priority"), nullable=False
    )
    due_date: Mapped[date | None] = mapped_column(Date)
    status: Mapped[TaskStatus] = mapped_column(
        _enum(TaskStatus, "audit_task_status"), default=TaskStatus.TODO, nullable=False
    )
    status_note: Mapped[str | None] = mapped_column(Text)
    # Shown to the client (read-only) when true; internal otherwise.
    client_visible: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Associated evidence: a technical evidence item and / or a client document request.
    technical_evidence_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("technical_evidence.id", ondelete="SET NULL")
    )
    document_request_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("document_requests.id", ondelete="SET NULL")
    )
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(String(100))
    due_notified_on: Mapped[date | None] = mapped_column(Date)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class AuditTaskEvent(_History, Base):
    __tablename__ = "audit_task_events"
    __table_args__ = (Index("ix_audit_task_events_task", "task_id", "created_at"),)

    task_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audit_tasks.id", ondelete="CASCADE"), nullable=False
    )


# ---------------------------------------------------------------------------
# Document / clarification requests
# ---------------------------------------------------------------------------


class DocumentRequest(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "document_requests"
    __table_args__ = (
        _audit_fk("fk_document_requests_audit_client"),
        UniqueConstraint("audit_id", "number", name="uq_document_requests_number"),
        CheckConstraint("version >= 1", name="version_positive"),
        Index("ix_document_requests_audit_status", "audit_id", "status"),
        Index("ix_document_requests_client_status", "client_organization_id", "status"),
        Index("ix_document_requests_due", "due_date"),
        _idempotency_index("document_requests"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    number: Mapped[int] = mapped_column(Integer, nullable=False)  # REQ-<n> within the audit
    kind: Mapped[RequestKind] = mapped_column(
        _enum(RequestKind, "document_request_kind"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    due_date: Mapped[date] = mapped_column(Date, nullable=False)
    status: Mapped[RequestStatus] = mapped_column(
        _enum(RequestStatus, "document_request_status"),
        default=RequestStatus.OPEN,
        nullable=False,
    )
    # Optional client contact expected to answer (a member of the client organisation).
    assignee_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    # Optional context: the vulnerability match this request is about.
    match_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("vulnerability_matches.id", ondelete="SET NULL")
    )
    response_text: Mapped[str | None] = mapped_column(Text)  # latest client answer
    responded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    responded_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    decision_note: Mapped[str | None] = mapped_column(Text)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decided_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(String(100))
    due_notified_on: Mapped[date | None] = mapped_column(Date)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class DocumentRequestEvent(_History, Base):
    __tablename__ = "document_request_events"
    __table_args__ = (Index("ix_document_request_events_request", "request_id", "created_at"),)

    request_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("document_requests.id", ondelete="CASCADE"), nullable=False
    )


# ---------------------------------------------------------------------------
# Files (request evidence, message attachments)
# ---------------------------------------------------------------------------


class OperationFile(UUIDPrimaryKey, Base):
    """A file uploaded to a document request or a conversation.

    Same pipeline as every other upload: real type from the file signature, size limit,
    SHA-256, encrypted quarantine, ClamAV, then clean storage under the client's prefix.
    Only CLEAN files can be downloaded, cited or attached. Versions are never
    overwritten: a new upload of the same file name is the next version.
    """

    __tablename__ = "operation_files"
    __table_args__ = (
        _audit_fk("fk_operation_files_audit_client"),
        UniqueConstraint(
            "owner_kind", "owner_id", "filename", "version", name="uq_operation_files_version"
        ),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint("size_bytes > 0", name="size_positive"),
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="sha256_format"),
        Index("ix_operation_files_owner", "owner_kind", "owner_id"),
        Index("ix_operation_files_scan", "scan_status"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    owner_kind: Mapped[FileOwnerKind] = mapped_column(
        _enum(FileOwnerKind, "operation_file_owner"), nullable=False
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    supersedes_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("operation_files.id", ondelete="SET NULL")
    )
    content_type: Mapped[str] = mapped_column(String(100), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(300), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    uploaded_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    uploaded_side: Mapped[str] = mapped_column(String(10), nullable=False)
    # Provenance: request id, declared vs detected type, original name; no secrets.
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    attached_message_id: Mapped[uuid.UUID | None] = mapped_column()
    scan_status: Mapped[DocumentScanStatus] = mapped_column(
        _enum(DocumentScanStatus, "document_scan_status"),
        default=DocumentScanStatus.PENDING,
        server_default=DocumentScanStatus.PENDING.value,
        nullable=False,
    )
    scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    scan_engine: Mapped[str | None] = mapped_column(String(200))
    scan_signature: Mapped[str | None] = mapped_column(String(200))
    scan_error: Mapped[str | None] = mapped_column(String(64))
    scan_attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    retain_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    purged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# ---------------------------------------------------------------------------
# Conversations
# ---------------------------------------------------------------------------


class Conversation(UUIDPrimaryKey, Base):
    __tablename__ = "conversations"
    __table_args__ = (
        _audit_fk("fk_conversations_audit_client"),
        UniqueConstraint(
            "audit_id",
            "subject_type",
            "subject_id",
            "internal",
            name="uq_conversations_subject",
        ),
        Index("ix_conversations_audit", "audit_id", "last_message_at"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    client_organization_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    subject_type: Mapped[ConversationSubject] = mapped_column(
        _enum(ConversationSubject, "conversation_subject"), nullable=False
    )
    subject_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    # Internal conversations are visible to the provider team only.
    internal: Mapped[bool] = mapped_column(Boolean, nullable=False)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )
    last_message_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Message(UUIDPrimaryKey, Base):
    """One message. Immutable: corrections are new messages."""

    __tablename__ = "messages"
    __table_args__ = (
        Index("ix_messages_conversation", "conversation_id", "created_at"),
        Index(
            "uq_messages_idempotency",
            "conversation_id",
            "author_user_id",
            "idempotency_key",
            unique=True,
            postgresql_where=text("idempotency_key IS NOT NULL"),
        ),
        CheckConstraint("char_length(body) BETWEEN 1 AND 10000", name="body_length"),
    )

    conversation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False
    )
    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audits.id", ondelete="CASCADE"), nullable=False
    )
    author_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    author_side: Mapped[str] = mapped_column(String(10), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    attachment_ids: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    requires_ack: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


class MessageReceipt(UUIDPrimaryKey, Base):
    """Read / acknowledged receipts: inserted once, never changed."""

    __tablename__ = "message_receipts"
    __table_args__ = (
        UniqueConstraint("message_id", "user_id", "kind", name="uq_message_receipts"),
    )

    message_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("messages.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    kind: Mapped[ReceiptKind] = mapped_column(
        _enum(ReceiptKind, "message_receipt_kind"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


# ---------------------------------------------------------------------------
# Remediation history
# ---------------------------------------------------------------------------


class RemediationEvent(_History, Base):
    __tablename__ = "remediation_events"
    __table_args__ = (Index("ix_remediation_events_remediation", "remediation_id", "created_at"),)

    remediation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("remediations.id", ondelete="CASCADE"), nullable=False
    )
    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audits.id", ondelete="CASCADE"), nullable=False
    )
