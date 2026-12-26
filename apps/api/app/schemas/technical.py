"""Schemas for the technical audit engine (Sprint 04)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import ConfigDict, Field, field_validator

from app.core.technical import (
    AgentStatus,
    CheckOutcome,
    Confidence,
    EvidenceValidation,
    ExecutionLocation,
    ExecutorKind,
    FindingStatus,
    HaltState,
    Impact,
    Severity,
    StopScope,
    TaskStatus,
)
from app.schemas.audits import UserRef
from app.schemas.common import ApiModel

_PROFILE_KEY = r"^[A-Z][A-Z0-9_]{2,63}$"


# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------


class ProfileOut(ApiModel):
    key: str
    version: int
    operations: list[str]
    impact: Impact
    asset_types: list[str]
    locations: list[ExecutionLocation]
    limits: dict[str, Any]
    requires_additional_approval: bool
    network_target: bool
    needs_hostname: bool
    enabled: bool
    permissions: list[str]


# ---------------------------------------------------------------------------
# Agents
# ---------------------------------------------------------------------------


class RegistrationTokenCreate(ApiModel):
    name: str = Field(min_length=2, max_length=120)
    audit_id: uuid.UUID | None = None
    allowed_profiles: list[str] = Field(min_length=1, max_length=10)

    @field_validator("allowed_profiles")
    @classmethod
    def _profiles(cls, v: list[str]) -> list[str]:
        import re

        for key in v:
            if not re.match(_PROFILE_KEY, key):
                raise ValueError("validation.invalid_choice")
        return v


class RegistrationTokenOut(ApiModel):
    id: uuid.UUID
    kind: ExecutorKind
    name: str
    audit_id: uuid.UUID | None
    allowed_profiles: list[str]
    expires_at: datetime
    used_at: datetime | None
    revoked_at: datetime | None
    agent_id: uuid.UUID | None
    created_at: datetime


class RegistrationTokenCreated(RegistrationTokenOut):
    # Returned exactly once; only its SHA-256 is stored.
    token: str


class AgentOut(ApiModel):
    id: uuid.UUID
    kind: ExecutorKind
    organization_id: uuid.UUID | None
    audit_id: uuid.UUID | None
    name: str
    allowed_profiles: list[str]
    status: AgentStatus
    online: bool
    version: str | None
    hostname: str | None
    os_info: str | None
    last_heartbeat_at: datetime | None
    last_seen_ip: str | None
    cert_not_after: datetime | None
    created_at: datetime
    revoked_at: datetime | None
    revocation_reason: str | None


class AgentRevoke(ApiModel):
    reason: str = Field(min_length=3, max_length=500)


# ---------------------------------------------------------------------------
# Eligibility & tasks
# ---------------------------------------------------------------------------


class TaskCreate(ApiModel):
    profile_key: str = Field(pattern=_PROFILE_KEY)
    location: ExecutionLocation
    asset_id: uuid.UUID | None = None
    target_network: str | None = Field(default=None, max_length=64)
    agent_id: uuid.UUID | None = None
    # The user must explicitly confirm the execution in the UI.
    confirm: Literal[True]


class EligibilityCheckOut(ApiModel):
    code: str
    passed: bool


class EligibilityOut(ApiModel):
    allowed: bool
    checks: list[EligibilityCheckOut]
    scope_version_id: uuid.UUID | None
    authorization_id: uuid.UUID | None


class TaskEventOut(ApiModel):
    id: uuid.UUID
    at: datetime
    kind: str
    actor: UserRef | None
    executor_id: uuid.UUID | None
    details: dict[str, Any]


class TaskOut(ApiModel):
    id: uuid.UUID
    audit_id: uuid.UUID
    asset_id: uuid.UUID | None
    asset_name: str | None
    target_network: str | None
    profile_key: str
    profile_version: int
    location: ExecutionLocation
    executor_id: uuid.UUID | None
    executor_name: str | None
    status: TaskStatus
    progress: int
    requested_by: UserRef | None
    created_at: datetime
    expires_at: datetime
    claimed_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None
    block_reasons: list[str]
    stop_reason: str | None
    stopped_at: datetime | None
    result_summary: dict[str, Any]
    # Whether the executor confirmed that its work actually stopped (see halt_state()).
    halt_state: HaltState
    scope_version_id: uuid.UUID
    authorization_id: uuid.UUID
    payload_sha256: str | None


class TaskDetailOut(TaskOut):
    events: list[TaskEventOut]


class StopRequest(ApiModel):
    reason: str = Field(min_length=3, max_length=500)


# ---------------------------------------------------------------------------
# Evidence & findings
# ---------------------------------------------------------------------------


class EvidenceOut(ApiModel):
    id: uuid.UUID
    audit_id: uuid.UUID
    organization_id: uuid.UUID
    asset_id: uuid.UUID | None
    task_id: uuid.UUID
    source: ExecutionLocation
    check_type: str
    target: str
    collected_at: datetime
    received_at: datetime
    scanner_name: str
    scanner_version: str
    profile_key: str
    profile_version: int
    outcome: CheckOutcome
    sha256: str
    size_bytes: int
    validation: EvidenceValidation
    provenance: dict[str, Any]
    error_code: str | None
    reviewed_at: datetime | None
    review_note: str | None
    # Sprint 12: when the raw output was disposed of (hash and metadata stay).
    disposed_at: datetime | None = Field(default=None, validation_alias="purged_at")


class EvidenceVerifyOut(ApiModel):
    id: uuid.UUID
    sha256: str
    intact: bool


class EvidenceReview(ApiModel):
    validation: Literal[EvidenceValidation.REVIEWED, EvidenceValidation.REJECTED]
    note: str | None = Field(default=None, max_length=2000)


class FindingOut(ApiModel):
    id: uuid.UUID
    audit_id: uuid.UUID
    asset_id: uuid.UUID | None
    asset_name: str | None
    target: str
    rule_id: str
    title: str
    recommendation: str
    external_title: str | None
    category: str
    severity: Severity
    confidence: Confidence
    status: FindingStatus
    source: ExecutionLocation
    scanner: str
    params: dict[str, Any]
    references: list[str]
    cve: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    occurrences: int
    evidence_ids: list[uuid.UUID]
    reviewed_by: UserRef | None
    reviewed_at: datetime | None
    review_note: str | None
    allowed_transitions: list[FindingStatus]
    # Sprint 11: the open contestation, and whether this user may open one (hint).
    contestation_id: uuid.UUID | None = None
    contestation_label: str | None = None
    can_contest: bool = False


class FindingReview(ApiModel):
    status: FindingStatus
    note: str | None = Field(default=None, max_length=2000)
    # A CVE may only be recorded by the reviewing auditor, after validation.
    cve: str | None = Field(default=None, pattern=r"^CVE-\d{4}-\d{4,7}$")
    severity: Severity | None = None


# ---------------------------------------------------------------------------
# Emergency stops & consents
# ---------------------------------------------------------------------------


class EmergencyStopCreate(ApiModel):
    scope: StopScope
    target_id: uuid.UUID | None = None
    reason: str = Field(min_length=3, max_length=500)


class EmergencyStopOut(ApiModel):
    id: uuid.UUID
    scope: StopScope
    target_id: uuid.UUID | None
    reason: str
    created_by: UserRef | None
    created_at: datetime
    lifted_at: datetime | None
    lifted_by: UserRef | None
    lift_reason: str | None
    stopped_tasks: int | None = None


class StopLift(ApiModel):
    reason: str = Field(min_length=3, max_length=500)


class ConsentCreate(ApiModel):
    profile_key: str = Field(pattern=_PROFILE_KEY)
    note: str | None = Field(default=None, max_length=1000)


class ConsentOut(ApiModel):
    id: uuid.UUID
    audit_id: uuid.UUID
    profile_key: str
    note: str | None
    approved_by: UserRef | None
    approved_at: datetime
    revoked_at: datetime | None


# ---------------------------------------------------------------------------
# Agent API (executor <-> platform)
# ---------------------------------------------------------------------------


class EnrollRequest(ApiModel):
    token: str = Field(min_length=20, max_length=200)
    csr_pem: str = Field(min_length=100, max_length=8000)
    hostname: str | None = Field(default=None, max_length=253)
    os_info: str | None = Field(default=None, max_length=120)
    version: str | None = Field(default=None, max_length=40)


class EnrollResponse(ApiModel):
    agent_id: uuid.UUID
    kind: ExecutorKind
    organization_id: uuid.UUID | None
    certificate_pem: str
    ca_certificate_pem: str
    certificate_not_after: datetime
    task_signing_keys: dict[str, str]
    task_issuer: str
    allowed_profiles: list[str]
    heartbeat_seconds: int


class HeartbeatRequest(ApiModel):
    version: str | None = Field(default=None, max_length=40)
    hostname: str | None = Field(default=None, max_length=253)
    os_info: str | None = Field(default=None, max_length=120)


class HeartbeatResponse(ApiModel):
    status: AgentStatus
    server_time: int
    allowed_profiles: list[str]
    task_signing_keys: dict[str, str]
    certificate_not_after: datetime | None
    stop_all: bool
    # Sprint 06.4 (R10): the platform accepts this agent's operational logs (cloud
    # executor, or local agent of an organisation that opted in). The agent forwards
    # only if its operator also enabled forwarding locally.
    log_forwarding: bool = False


class AgentLogEvent(ApiModel):
    # Text is hashed as sent (event_id): no whitespace stripping.
    model_config = ConfigDict(from_attributes=True, extra="forbid", str_strip_whitespace=False)

    seq: int = Field(ge=1, le=2**62)
    ts: str = Field(min_length=10, max_length=40)
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
    logger: str = Field(min_length=1, max_length=100)
    message: str = Field(max_length=2000)
    event_id: str = Field(pattern=r"^[0-9a-f]{64}$")


class AgentLogBatch(ApiModel):
    events: list[AgentLogEvent] = Field(max_length=200)
    # Events the agent had to discard (bounded spool full while offline).
    dropped: int = Field(default=0, ge=0, le=10_000_000)


class AgentLogResponse(ApiModel):
    accepted: int
    duplicates: int
    last_seq: int | None


class AgentLogCentralization(ApiModel):
    enabled: bool


class AgentLogCentralizationChange(AgentLogCentralization):
    reason: str = Field(min_length=10, max_length=500)


class ClaimResponse(ApiModel):
    task: dict[str, Any] | None  # signed envelope


class ExecutionRef(ApiModel):
    execution_id: uuid.UUID


class ProgressRequest(ExecutionRef):
    progress: int = Field(ge=0, le=100)


class DecisionResponse(ApiModel):
    go: bool
    status: TaskStatus
    reasons: list[str]


class CheckResultIn(ApiModel):
    operation: str = Field(max_length=40)
    target: str = Field(min_length=1, max_length=300)
    outcome: CheckOutcome
    collected_at: datetime
    scanner_name: str = Field(min_length=1, max_length=60)
    scanner_version: str = Field(min_length=1, max_length=60)
    raw: dict[str, Any]
    raw_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    error_code: str | None = Field(default=None, max_length=80)


class TerminationIn(ApiModel):
    """How the executor's work ended (Sprint 04.2): reported by the executor itself.

    ``worker_stopped`` false means an operation did not return after cancellation: the
    executor gives up on it and restarts its process; the platform records that the
    stop was *not* confirmed as complete.
    """

    cancel_requested: bool
    reason: Literal["stopped", "deadline", "platform_unreachable", "stop_all"] | None = None
    worker_stopped: bool
    stop_latency_ms: int | None = Field(default=None, ge=0, le=86_400_000)
    aborted_io: list[
        Literal["stopped", "deadline", "platform_unreachable", "stop_all", "operation_timeout"]
    ] = Field(default_factory=list, max_length=5)


class ResultsRequest(ExecutionRef):
    results: list[CheckResultIn] = Field(max_length=300)
    termination: TerminationIn | None = None


class ResultsResponse(ApiModel):
    status: TaskStatus
    evidence: int
    findings: int


class RenewRequest(ApiModel):
    csr_pem: str = Field(min_length=100, max_length=8000)


class RenewResponse(ApiModel):
    certificate_pem: str
    certificate_not_after: datetime


class UpdateInfo(ApiModel):
    latest_version: str | None
    # Updates are distributed as signed packages out of band; the agent never
    # downloads and executes code from this API.
    instructions: str
