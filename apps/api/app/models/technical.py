"""Technical audit engine tables (Sprint 04).

* ``agents``: registered executors. ``kind=cloud`` are CYBERAUDIT PRO scanner workers
  (platform-owned, ``organization_id`` NULL); ``kind=agent`` are local agents bound to
  exactly one client organisation. Identity = an individual client certificate
  (``cert_serial``); nothing else authenticates an executor.
* ``agent_registration_tokens``: one-time enrolment tokens, stored as SHA-256 only.
* ``agent_request_nonces``: replay protection for signed agent API requests.
* ``technical_tasks``: the secure task queue (PostgreSQL, not Redis). The signed
  envelope is produced at claim time, bound to the claiming executor.
* ``technical_task_events``: execution history.
* ``technical_evidence``: raw results kept in the encrypted document store; only the
  SHA-256, the storage key and a sanitised summary live in the database.
* ``technical_findings``: normalised findings awaiting human review.
* ``emergency_stops``: task / audit / agent / organisation / platform kill switches.
* ``profile_consents``: client consent for profiles flagged
  ``requires_additional_approval``.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Table,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.technical import (
    AgentStatus,
    CheckOutcome,
    Confidence,
    EvidenceValidation,
    ExecutionLocation,
    ExecutorKind,
    FindingStatus,
    Severity,
    StopScope,
    TaskStatus,
)
from app.db.base import Base, Timestamps, UUIDPrimaryKey, utcnow
from app.models.organization import _enum


class Agent(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "agents"
    __table_args__ = (
        # A cloud executor belongs to the platform; a local agent to one organisation.
        CheckConstraint(
            "(kind = 'cloud') = (organization_id IS NULL)", name="kind_matches_organization"
        ),
        CheckConstraint(
            "(status = 'revoked') = (revoked_at IS NOT NULL)", name="revocation_consistent"
        ),
        Index("ix_agents_org_status", "organization_id", "status"),
    )

    kind: Mapped[ExecutorKind] = mapped_column(_enum(ExecutorKind, "executor_kind"), nullable=False)
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE")
    )
    # Optional binding to a single audit; NULL = any audit of the organisation.
    audit_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("audits.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    allowed_profiles: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    status: Mapped[AgentStatus] = mapped_column(
        _enum(AgentStatus, "agent_status"), default=AgentStatus.ACTIVE, nullable=False
    )
    cert_serial: Mapped[str | None] = mapped_column(String(64), unique=True)
    cert_not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[str | None] = mapped_column(String(40))
    hostname: Mapped[str | None] = mapped_column(String(253))
    os_info: Mapped[str | None] = mapped_column(String(120))
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen_ip: Mapped[str | None] = mapped_column(String(45))
    # Sprint 06.4 (R10): highest log sequence number received from this agent (gaps are
    # reported); NULL while the agent has sent no log.
    log_last_seq: Mapped[int | None] = mapped_column(BigInteger)
    registered_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    revocation_reason: Mapped[str | None] = mapped_column(Text)


class AgentRegistrationToken(UUIDPrimaryKey, Base):
    __tablename__ = "agent_registration_tokens"
    __table_args__ = (
        CheckConstraint(
            "(kind = 'cloud') = (organization_id IS NULL)", name="kind_matches_organization"
        ),
    )

    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    kind: Mapped[ExecutorKind] = mapped_column(_enum(ExecutorKind, "executor_kind"), nullable=False)
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), index=True
    )
    audit_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("audits.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    allowed_profiles: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    agent_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agents.id", ondelete="SET NULL"))
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), default=utcnow, nullable=False
    )


class AgentRequestNonce(Base):
    __tablename__ = "agent_request_nonces"

    agent_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), primary_key=True
    )
    nonce: Mapped[str] = mapped_column(String(64), primary_key=True)
    seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False, index=True
    )


class TechnicalTask(UUIDPrimaryKey, Base):
    __tablename__ = "technical_tasks"
    __table_args__ = (
        CheckConstraint(
            "(asset_id IS NULL) <> (target_network IS NULL)", name="exactly_one_target"
        ),
        CheckConstraint("location = 'cloud' OR executor_id IS NOT NULL", name="agent_assigned"),
        Index("ix_technical_tasks_audit_status", "audit_id", "status"),
        Index("ix_technical_tasks_queue", "status", "location", "executor_id"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audits.id", ondelete="CASCADE"), nullable=False
    )
    client_organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    provider_organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    target_network: Mapped[str | None] = mapped_column(String(64))
    profile_key: Mapped[str] = mapped_column(String(64), nullable=False)
    profile_version: Mapped[int] = mapped_column(Integer, nullable=False)
    location: Mapped[ExecutionLocation] = mapped_column(
        _enum(ExecutionLocation, "execution_location"), nullable=False
    )
    # Destination. For agent tasks fixed at creation; for cloud tasks set at claim.
    executor_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("agents.id", ondelete="SET NULL")
    )
    scope_version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audit_scope_versions.id", ondelete="RESTRICT"), nullable=False
    )
    authorization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audit_authorizations.id", ondelete="RESTRICT"), nullable=False
    )
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    status: Mapped[TaskStatus] = mapped_column(
        _enum(TaskStatus, "technical_task_status"), default=TaskStatus.QUEUED, nullable=False
    )
    # Signed envelope delivered to the executor (set at claim).
    envelope: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    payload_sha256: Mapped[str | None] = mapped_column(String(64))
    nonce: Mapped[str | None] = mapped_column(String(64), unique=True)
    execution_id: Mapped[uuid.UUID | None] = mapped_column(unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), default=utcnow, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    progress: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Deliveries so far: an unstarted task whose lease lapsed is re-queued (bounded).
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    block_reasons: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    stop_reason: Mapped[str | None] = mapped_column(Text)
    stopped_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    result_summary: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)

    events: Mapped[list[TechnicalTaskEvent]] = relationship(
        cascade="all, delete-orphan", order_by="TechnicalTaskEvent.at"
    )


class TechnicalTaskEvent(UUIDPrimaryKey, Base):
    __tablename__ = "technical_task_events"

    task_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("technical_tasks.id", ondelete="CASCADE"), index=True, nullable=False
    )
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    executor_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("agents.id", ondelete="SET NULL")
    )
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)


class TechnicalEvidence(UUIDPrimaryKey, Base):
    __tablename__ = "technical_evidence"
    __table_args__ = (
        # Sprint 05.1: ``part`` numbers the batches of one check (software inventory);
        # every other check has exactly one part.
        UniqueConstraint(
            "task_id", "check_type", "target", "part", name="uq_evidence_task_check_part"
        ),
        Index("ix_technical_evidence_audit", "audit_id", "collected_at"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audits.id", ondelete="CASCADE"), nullable=False
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"))
    task_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("technical_tasks.id", ondelete="CASCADE"), index=True, nullable=False
    )
    source: Mapped[ExecutionLocation] = mapped_column(
        _enum(ExecutionLocation, "execution_location"), nullable=False
    )
    check_type: Mapped[str] = mapped_column(String(40), nullable=False)
    target: Mapped[str] = mapped_column(String(300), nullable=False)
    part: Mapped[int] = mapped_column(Integer, default=1, server_default="1", nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    scanner_name: Mapped[str] = mapped_column(String(60), nullable=False)
    scanner_version: Mapped[str] = mapped_column(String(60), nullable=False)
    executor_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("agents.id", ondelete="SET NULL")
    )
    profile_key: Mapped[str] = mapped_column(String(64), nullable=False)
    profile_version: Mapped[int] = mapped_column(Integer, nullable=False)
    outcome: Mapped[CheckOutcome] = mapped_column(
        _enum(CheckOutcome, "check_outcome"), nullable=False
    )
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    storage_key: Mapped[str] = mapped_column(String(500), nullable=False)
    validation: Mapped[EvidenceValidation] = mapped_column(
        _enum(EvidenceValidation, "evidence_validation"),
        default=EvidenceValidation.RECEIVED,
        nullable=False,
    )
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(80))
    reviewed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_note: Mapped[str | None] = mapped_column(Text)
    # Sprint 12: as for every other stored file. Older rows have no date; the service
    # then counts the platform's minimum from ``received_at``.
    retain_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    purged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


finding_evidence = Table(
    "technical_finding_evidence",
    Base.metadata,
    Column(
        "finding_id",
        ForeignKey("technical_findings.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "evidence_id",
        ForeignKey("technical_evidence.id", ondelete="CASCADE"),
        primary_key=True,
    ),
)


class TechnicalFinding(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "technical_findings"
    __table_args__ = (
        UniqueConstraint("audit_id", "fingerprint", name="uq_finding_audit_fingerprint"),
        UniqueConstraint("id", "audit_id", "organization_id", name="uq_finding_id_audit_org"),
        Index("ix_technical_findings_audit_status", "audit_id", "status"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audits.id", ondelete="CASCADE"), nullable=False
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"))
    target: Mapped[str] = mapped_column(String(300), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(80), nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False)
    severity: Mapped[Severity] = mapped_column(_enum(Severity, "finding_severity"), nullable=False)
    confidence: Mapped[Confidence] = mapped_column(
        _enum(Confidence, "finding_confidence"), nullable=False
    )
    status: Mapped[FindingStatus] = mapped_column(
        _enum(FindingStatus, "finding_status"), default=FindingStatus.DETECTED, nullable=False
    )
    source: Mapped[ExecutionLocation] = mapped_column(
        _enum(ExecutionLocation, "execution_location"), nullable=False
    )
    scanner: Mapped[str] = mapped_column(String(60), nullable=False)
    # Observed facts that parametrise the localised title / description.
    params: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    # Scanner-provided text (e.g. a ZAP alert name) shown verbatim, never translated.
    external_title: Mapped[str | None] = mapped_column(String(300))
    references: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    # Set only by a human auditor after validation; scanners never assign CVEs.
    cve: Mapped[str | None] = mapped_column(String(20))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    occurrences: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    reviewed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_note: Mapped[str | None] = mapped_column(Text)

    evidence: Mapped[list[TechnicalEvidence]] = relationship(
        secondary=finding_evidence, order_by="TechnicalEvidence.collected_at"
    )


class EmergencyStop(UUIDPrimaryKey, Base):
    __tablename__ = "emergency_stops"
    __table_args__ = (
        CheckConstraint("(scope = 'platform') = (target_id IS NULL)", name="target_matches_scope"),
        Index("ix_emergency_stops_active", "scope", "target_id", "lifted_at"),
    )

    scope: Mapped[StopScope] = mapped_column(_enum(StopScope, "stop_scope"), nullable=False)
    target_id: Mapped[uuid.UUID | None] = mapped_column()
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    # Organisation of the person who triggered it (for listing / tenant isolation).
    actor_organization_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="SET NULL")
    )
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), default=utcnow, nullable=False
    )
    lifted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lifted_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    lift_reason: Mapped[str | None] = mapped_column(Text)


class ProfileConsent(UUIDPrimaryKey, Base):
    __tablename__ = "profile_consents"
    __table_args__ = (Index("ix_profile_consents_audit", "audit_id", "profile_key"),)

    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audits.id", ondelete="CASCADE"), nullable=False
    )
    client_organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    profile_key: Mapped[str] = mapped_column(String(64), nullable=False)
    note: Mapped[str | None] = mapped_column(Text)
    approved_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    approved_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )


class AgentLogReceipt(Base):
    """Sprint 06.4 (R10): one row per log event accepted from a local agent, so a
    batch resent after a lost connection is not ingested twice (``event_id`` is chosen
    by the agent: SHA-256 of agent, sequence and content). Purged after 30 days."""

    __tablename__ = "agent_log_receipts"
    __table_args__ = (Index("ix_agent_log_receipts_received_at", "received_at"),)

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    seq: Mapped[int] = mapped_column(BigInteger, nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
