"""Domain vocabulary for audit operations (Sprint 07).

Teams, calendar, tasks, client document requests, remediation lifecycle and contextual
communication. Every status machine below is the single source of truth for the API;
none of these workflows can change an audit's conclusions: tasks, requests and messages
never touch findings, vulnerability statuses, risk assessments or report decisions.
"""

from __future__ import annotations

from enum import StrEnum

# ---------------------------------------------------------------------------
# Audit team (extension of the Sprint 03 team)
# ---------------------------------------------------------------------------


class TeamMemberStatus(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"  # temporarily no rights; history kept
    WITHDRAWN = "withdrawn"  # access withdrawn; the row stays as history


TEAM_MEMBER_TRANSITIONS: dict[TeamMemberStatus, frozenset[TeamMemberStatus]] = {
    TeamMemberStatus.ACTIVE: frozenset({TeamMemberStatus.SUSPENDED, TeamMemberStatus.WITHDRAWN}),
    TeamMemberStatus.SUSPENDED: frozenset({TeamMemberStatus.ACTIVE, TeamMemberStatus.WITHDRAWN}),
    TeamMemberStatus.WITHDRAWN: frozenset({TeamMemberStatus.ACTIVE}),  # reinstatement
}


class TechnicalDomain(StrEnum):
    """Technical areas a team member can be responsible for."""

    NETWORK = "network"
    WEB_APPLICATIONS = "web_applications"
    CLOUD = "cloud"
    IDENTITY = "identity"
    ENDPOINTS = "endpoints"
    DATABASES = "databases"
    VULNERABILITY_MANAGEMENT = "vulnerability_management"
    GOVERNANCE = "governance"
    COMPLIANCE = "compliance"
    PHYSICAL = "physical"
    OTHER = "other"


# ---------------------------------------------------------------------------
# Calendar
# ---------------------------------------------------------------------------


class CalendarEventKind(StrEnum):
    OPENING_MEETING = "opening_meeting"
    TECHNICAL_MEETING = "technical_meeting"
    RESULTS_MEETING = "results_meeting"
    MILESTONE = "milestone"
    DELIVERY_DEADLINE = "delivery_deadline"
    REMEDIATION_DEADLINE = "remediation_deadline"
    OTHER_MEETING = "other_meeting"


# Kinds that occupy the attendees' time: they must not overlap for any attendee.
MEETING_KINDS: frozenset[CalendarEventKind] = frozenset(
    {
        CalendarEventKind.OPENING_MEETING,
        CalendarEventKind.TECHNICAL_MEETING,
        CalendarEventKind.RESULTS_MEETING,
        CalendarEventKind.OTHER_MEETING,
    }
)


class CalendarEventStatus(StrEnum):
    SCHEDULED = "scheduled"
    CANCELLED = "cancelled"


class CalendarVisibility(StrEnum):
    TEAM = "team"  # provider team only
    ENGAGEMENT = "engagement"  # also visible to the audited client


# ---------------------------------------------------------------------------
# Tasks
# ---------------------------------------------------------------------------


class TaskStatus(StrEnum):
    TODO = "TODO"
    IN_PROGRESS = "IN_PROGRESS"
    BLOCKED = "BLOCKED"
    WAITING_CLIENT = "WAITING_CLIENT"
    WAITING_REVIEW = "WAITING_REVIEW"
    DONE = "DONE"
    CANCELLED = "CANCELLED"


TASK_TRANSITIONS: dict[TaskStatus, frozenset[TaskStatus]] = {
    TaskStatus.TODO: frozenset(
        {
            TaskStatus.IN_PROGRESS,
            TaskStatus.BLOCKED,
            TaskStatus.WAITING_CLIENT,
            TaskStatus.CANCELLED,
        }
    ),
    TaskStatus.IN_PROGRESS: frozenset(
        {
            TaskStatus.TODO,
            TaskStatus.BLOCKED,
            TaskStatus.WAITING_CLIENT,
            TaskStatus.WAITING_REVIEW,
            TaskStatus.DONE,
            TaskStatus.CANCELLED,
        }
    ),
    TaskStatus.BLOCKED: frozenset({TaskStatus.TODO, TaskStatus.IN_PROGRESS, TaskStatus.CANCELLED}),
    TaskStatus.WAITING_CLIENT: frozenset(
        {TaskStatus.IN_PROGRESS, TaskStatus.BLOCKED, TaskStatus.CANCELLED}
    ),
    TaskStatus.WAITING_REVIEW: frozenset(
        {TaskStatus.IN_PROGRESS, TaskStatus.DONE, TaskStatus.CANCELLED}
    ),
    TaskStatus.DONE: frozenset(),
    TaskStatus.CANCELLED: frozenset(),
}

TASK_TERMINAL: frozenset[TaskStatus] = frozenset({TaskStatus.DONE, TaskStatus.CANCELLED})
# A reason is mandatory when entering these statuses.
TASK_NOTE_REQUIRED: frozenset[TaskStatus] = frozenset({TaskStatus.BLOCKED, TaskStatus.CANCELLED})


class TaskPriority(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ---------------------------------------------------------------------------
# Client document / clarification requests
# ---------------------------------------------------------------------------


class RequestKind(StrEnum):
    DOCUMENT = "document"
    CLARIFICATION = "clarification"
    EVIDENCE = "evidence"


class RequestStatus(StrEnum):
    OPEN = "OPEN"
    CLIENT_RESPONDED = "CLIENT_RESPONDED"
    UNDER_REVIEW = "UNDER_REVIEW"
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


REQUEST_TRANSITIONS: dict[RequestStatus, frozenset[RequestStatus]] = {
    RequestStatus.OPEN: frozenset({RequestStatus.CLIENT_RESPONDED, RequestStatus.EXPIRED}),
    RequestStatus.CLIENT_RESPONDED: frozenset(
        {RequestStatus.CLIENT_RESPONDED, RequestStatus.UNDER_REVIEW}
    ),
    RequestStatus.UNDER_REVIEW: frozenset({RequestStatus.ACCEPTED, RequestStatus.REJECTED}),
    RequestStatus.ACCEPTED: frozenset(),
    RequestStatus.REJECTED: frozenset({RequestStatus.CLIENT_RESPONDED, RequestStatus.EXPIRED}),
    RequestStatus.EXPIRED: frozenset({RequestStatus.OPEN}),  # reopened with a new due date
}

# Statuses in which the client may still answer.
REQUEST_ANSWERABLE: frozenset[RequestStatus] = frozenset(
    {RequestStatus.OPEN, RequestStatus.CLIENT_RESPONDED, RequestStatus.REJECTED}
)


# ---------------------------------------------------------------------------
# Remediation lifecycle (extension of the Sprint 05 remediation)
# ---------------------------------------------------------------------------


class RemediationLifecycle(StrEnum):
    OPEN = "OPEN"
    PLANNED = "PLANNED"
    IN_PROGRESS = "IN_PROGRESS"
    IMPLEMENTED = "IMPLEMENTED"  # declared by the client: NOT a verification
    RETEST_REQUIRED = "RETEST_REQUIRED"
    VERIFIED = "VERIFIED"  # only after an auditor's retest with result FIXED
    ACCEPTED_RISK = "ACCEPTED_RISK"  # four-eyes risk acceptance; the finding stays
    REOPENED = "REOPENED"


# Client-side moves (remediation owner). VERIFIED / ACCEPTED_RISK / RETEST_REQUIRED /
# REOPENED are never reachable from the client side.
CLIENT_LIFECYCLE_TRANSITIONS: dict[RemediationLifecycle, frozenset[RemediationLifecycle]] = {
    RemediationLifecycle.OPEN: frozenset(
        {RemediationLifecycle.PLANNED, RemediationLifecycle.IN_PROGRESS}
    ),
    RemediationLifecycle.REOPENED: frozenset(
        {RemediationLifecycle.PLANNED, RemediationLifecycle.IN_PROGRESS}
    ),
    RemediationLifecycle.PLANNED: frozenset(
        {RemediationLifecycle.PLANNED, RemediationLifecycle.IN_PROGRESS}
    ),
    RemediationLifecycle.IN_PROGRESS: frozenset({RemediationLifecycle.IMPLEMENTED}),
}


# ---------------------------------------------------------------------------
# Communication
# ---------------------------------------------------------------------------


class ConversationSubject(StrEnum):
    AUDIT = "audit"
    FINDING = "finding"  # technical finding (provider-internal)
    VULNERABILITY = "vulnerability"  # CVE <-> asset match
    DOCUMENT_REQUEST = "document_request"
    REMEDIATION = "remediation"
    REPORT = "report"
    TASK = "task"  # provider-internal


# Subjects that exist only on the provider side: their conversations are internal.
PROVIDER_ONLY_SUBJECTS: frozenset[ConversationSubject] = frozenset(
    {ConversationSubject.FINDING, ConversationSubject.TASK}
)


class ReceiptKind(StrEnum):
    READ = "read"
    ACKNOWLEDGED = "acknowledged"


class FileOwnerKind(StrEnum):
    DOCUMENT_REQUEST = "document_request"
    CONVERSATION = "conversation"
    QUESTIONNAIRE_ANSWER = "questionnaire_answer"  # Sprint 08: evidence for a question
    CONTESTATION = "contestation"  # Sprint 11: the client's evidence for a contestation
    CLIENT_FIX = "client_fix"  # Sprint 16: proof of a fix, from the client or an audit team


MAX_MESSAGE_LENGTH = 10_000
