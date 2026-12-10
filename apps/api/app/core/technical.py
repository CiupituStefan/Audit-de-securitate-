"""Technical audit engine vocabulary and the versioned scan-profile registry (Sprint 04).

Profiles are defined **in code** and are immutable once released: changing what a
profile does means publishing a new version. Users only pick a profile; they never pass
commands, ports, scripts or scanner arguments. Executors (cloud scanners and local
agents) carry their own independent copy of the allowed operations and refuse anything
that is not in it.

Nothing here performs exploitation, brute force, fuzzing, UDP scans, aggressive version
detection or arbitrary NSE scripts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from app.core.audit_domain import AssetType


class ExecutionLocation(StrEnum):
    CLOUD = "cloud"  # CYBERAUDIT PRO scanner workers, public targets only
    AGENT = "agent"  # local agent inside the client's infrastructure


class ExecutorKind(StrEnum):
    CLOUD = "cloud"
    AGENT = "agent"


class AgentStatus(StrEnum):
    ACTIVE = "active"
    REVOKED = "revoked"


class TaskStatus(StrEnum):
    QUEUED = "QUEUED"  # signed, waiting for its executor
    CLAIMED = "CLAIMED"  # delivered to the executor (lease running)
    RUNNING = "RUNNING"  # start approved by a fresh gate evaluation
    COMPLETED = "COMPLETED"  # every check produced a result
    PARTIAL = "PARTIAL"  # some checks incomplete / unavailable
    FAILED = "FAILED"  # the executor reported a failure
    BLOCKED = "BLOCKED"  # the gate refused it at claim/start/progress time
    STOPPED = "STOPPED"  # emergency stop / user stop; never restarted
    EXPIRED = "EXPIRED"  # not started (or not finished) before expires_at


class HaltState(StrEnum):
    """Did the executor's work really stop? (Sprint 04.2)

    A STOPPED/BLOCKED status records the platform's *decision*; the executor learns it
    at its next progress report and needs time to abort what is in flight. This state
    says what is actually known about the executor side, so the UI never shows a stop
    as complete before the executor confirmed it.
    """

    NOT_APPLICABLE = "not_applicable"  # not interrupted (still running, or finished)
    NOTHING_STARTED = "nothing_started"  # interrupted before the executor started
    AWAITING_EXECUTOR = "awaiting_executor"  # stop decided, executor has not reported
    EXECUTOR_CONFIRMED = "executor_confirmed"  # executor reported its worker stopped
    OPERATION_ABANDONED = "operation_abandoned"  # an operation ignored the stop; the
    # executor reported it and restarts its process (the operation may have run on)
    UNCONFIRMED = "unconfirmed"  # results arrived without a termination record


def halt_state(
    status: TaskStatus, started_at: object, result_summary: dict[str, object]
) -> HaltState:
    termination = result_summary.get("termination")
    interrupted = status in (TaskStatus.STOPPED, TaskStatus.BLOCKED) or bool(
        isinstance(termination, dict) and termination.get("cancel_requested")
    )
    if not interrupted:
        return HaltState.NOT_APPLICABLE
    if started_at is None:
        return HaltState.NOTHING_STARTED
    if not result_summary.get("submitted"):
        return HaltState.AWAITING_EXECUTOR
    if not isinstance(termination, dict):
        return HaltState.UNCONFIRMED
    if termination.get("worker_stopped"):
        return HaltState.EXECUTOR_CONFIRMED
    return HaltState.OPERATION_ABANDONED


TERMINAL_TASK_STATUSES: frozenset[TaskStatus] = frozenset(
    {
        TaskStatus.COMPLETED,
        TaskStatus.PARTIAL,
        TaskStatus.FAILED,
        TaskStatus.BLOCKED,
        TaskStatus.STOPPED,
        TaskStatus.EXPIRED,
    }
)
LIVE_TASK_STATUSES: frozenset[TaskStatus] = frozenset(
    {TaskStatus.QUEUED, TaskStatus.CLAIMED, TaskStatus.RUNNING}
)


class CheckOutcome(StrEnum):
    """Result of one check. Only ``success`` evidence can produce findings."""

    SUCCESS = "success"  # the check ran and produced a complete observation
    FAILED = "failed"  # the check ran and the target refused / errored
    INCOMPLETE = "incomplete"  # partial data (timeout, limit reached...)
    UNAVAILABLE = "unavailable"  # the target or the scanner service was unreachable
    UNKNOWN = "unknown"  # the executor could not classify the result


class EvidenceValidation(StrEnum):
    RECEIVED = "received"  # stored, integrity recorded, not reviewed
    REVIEWED = "reviewed"  # an auditor reviewed it
    REJECTED = "rejected"  # an auditor rejected it as unreliable


class StopScope(StrEnum):
    TASK = "task"
    AUDIT = "audit"
    AGENT = "agent"
    ORGANIZATION = "organization"
    PLATFORM = "platform"


class FindingStatus(StrEnum):
    DETECTED = "DETECTED"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    CONFIRMED = "CONFIRMED"
    REJECTED = "REJECTED"
    REMEDIATION_IN_PROGRESS = "REMEDIATION_IN_PROGRESS"
    RESOLVED = "RESOLVED"
    REOPENED = "REOPENED"


# Human review transitions. Executors never call these: a scanner can only create
# DETECTED findings (or re-open RESOLVED ones when it sees the issue again).
FINDING_TRANSITIONS: dict[FindingStatus, frozenset[FindingStatus]] = {
    FindingStatus.DETECTED: frozenset(
        {FindingStatus.NEEDS_REVIEW, FindingStatus.CONFIRMED, FindingStatus.REJECTED}
    ),
    FindingStatus.NEEDS_REVIEW: frozenset({FindingStatus.CONFIRMED, FindingStatus.REJECTED}),
    FindingStatus.CONFIRMED: frozenset(
        {FindingStatus.REMEDIATION_IN_PROGRESS, FindingStatus.RESOLVED, FindingStatus.REJECTED}
    ),
    FindingStatus.REJECTED: frozenset({FindingStatus.NEEDS_REVIEW}),
    FindingStatus.REMEDIATION_IN_PROGRESS: frozenset({FindingStatus.RESOLVED}),
    FindingStatus.RESOLVED: frozenset({FindingStatus.REOPENED}),
    FindingStatus.REOPENED: frozenset(
        {FindingStatus.CONFIRMED, FindingStatus.REMEDIATION_IN_PROGRESS, FindingStatus.RESOLVED}
    ),
}
# Findings the audited client can see: only those a human auditor has confirmed.
CLIENT_VISIBLE_FINDINGS: frozenset[FindingStatus] = frozenset(
    {
        FindingStatus.CONFIRMED,
        FindingStatus.REMEDIATION_IN_PROGRESS,
        FindingStatus.RESOLVED,
        FindingStatus.REOPENED,
    }
)


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Impact(StrEnum):
    PASSIVE = "passive"  # public information only (DNS, certificates)
    LOW = "low"  # a handful of ordinary requests / connections


# ---------------------------------------------------------------------------
# Operations: the closed set of things an executor may do.
# ---------------------------------------------------------------------------


class Operation(StrEnum):
    DNS_RECORDS = "dns.records"
    DNS_SECURITY = "dns.security"
    TLS_CERTIFICATE = "tls.certificate"
    TLS_PROTOCOLS = "tls.protocols"
    HTTP_HEADERS = "http.headers"
    HTTP_REDIRECTS = "http.redirects"
    TCP_CONNECT = "tcp.connect"  # nmap -sT on the profile's fixed port list
    WEB_PASSIVE = "web.passive"  # OWASP ZAP, passive rules only
    DISCOVERY_SWEEP = "discovery.sweep"  # agent only, approved ranges only
    GREENBONE_SCAN = "greenbone.scan"  # disabled (feature flag), not in any default profile
    # Sprint 05.1: read-only package inventory of the local agent's own host.
    INVENTORY_PACKAGES = "inventory.packages"


# Checks whose results may come in several parts (batches) for one target.
MULTI_PART_OPERATIONS = frozenset({Operation.INVENTORY_PACKAGES})


# Ports for LIMITED_TCP_CONNECTIVITY. Fixed by the profile version, never user input.
LIMITED_TCP_PORTS: tuple[int, ...] = (
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    143,
    443,
    445,
    465,
    587,
    993,
    995,
    1433,
    3306,
    3389,
    5432,
    6379,
    8080,
    8443,
    9200,
    27017,
)
DISCOVERY_PORTS: tuple[int, ...] = (22, 80, 135, 139, 443, 445, 3389)


@dataclass(frozen=True)
class Limits:
    timeout_seconds: int  # whole task
    per_check_timeout_seconds: int
    max_targets: int
    max_hosts: int  # for network targets (discovery)
    max_connections_per_second: int
    max_redirects: int = 5
    max_response_bytes: int = 1_048_576
    ports: tuple[int, ...] = ()
    max_items: int = 0  # inventory profiles only: most packages a task may report

    def as_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "timeout_seconds": self.timeout_seconds,
            "per_check_timeout_seconds": self.per_check_timeout_seconds,
            "max_targets": self.max_targets,
            "max_hosts": self.max_hosts,
            "max_connections_per_second": self.max_connections_per_second,
            "max_redirects": self.max_redirects,
            "max_response_bytes": self.max_response_bytes,
            "ports": list(self.ports),
        }
        if self.max_items:  # absent for every other profile (payloads unchanged)
            out["max_items"] = self.max_items
        return out


_ALL_TECH_ASSETS: frozenset[AssetType] = frozenset(
    {
        AssetType.SERVER,
        AssetType.WEB_APPLICATION,
        AssetType.API,
        AssetType.DOMAIN,
        AssetType.CLOUD_SERVICE,
        AssetType.NETWORK_DEVICE,
        AssetType.DATABASE,
        AssetType.OTHER,
    }
)
_WEB_ASSETS: frozenset[AssetType] = frozenset(
    {AssetType.WEB_APPLICATION, AssetType.API, AssetType.DOMAIN, AssetType.SERVER}
)


@dataclass(frozen=True)
class ScanProfile:
    key: str
    version: int
    operations: tuple[Operation, ...]
    impact: Impact
    asset_types: frozenset[AssetType]
    locations: frozenset[ExecutionLocation]
    limits: Limits
    # Client consent for this profile is needed in addition to the authorization.
    requires_additional_approval: bool = False
    # Targets a network range (agent discovery) instead of individual assets.
    network_target: bool = False
    needs_hostname: bool = False
    feature_flag: str | None = None  # settings attribute that must be true
    permissions: tuple[str, ...] = field(default=("technical:execute",))

    @property
    def ref(self) -> str:
        return f"{self.key}@v{self.version}"


PROFILES: tuple[ScanProfile, ...] = (
    ScanProfile(
        key="PASSIVE_RECON",
        version=1,
        operations=(Operation.DNS_RECORDS, Operation.TLS_CERTIFICATE),
        impact=Impact.PASSIVE,
        asset_types=_ALL_TECH_ASSETS,
        locations=frozenset({ExecutionLocation.CLOUD, ExecutionLocation.AGENT}),
        limits=Limits(120, 20, 10, 1, 5),
    ),
    ScanProfile(
        key="DNS_SECURITY",
        version=1,
        operations=(Operation.DNS_RECORDS, Operation.DNS_SECURITY),
        impact=Impact.PASSIVE,
        asset_types=frozenset({AssetType.DOMAIN, AssetType.WEB_APPLICATION, AssetType.API}),
        locations=frozenset({ExecutionLocation.CLOUD, ExecutionLocation.AGENT}),
        limits=Limits(120, 20, 10, 1, 10),
        needs_hostname=True,
    ),
    ScanProfile(
        key="TLS_SECURITY",
        version=1,
        operations=(Operation.TLS_CERTIFICATE, Operation.TLS_PROTOCOLS),
        impact=Impact.LOW,
        asset_types=_ALL_TECH_ASSETS,
        locations=frozenset({ExecutionLocation.CLOUD, ExecutionLocation.AGENT}),
        limits=Limits(180, 20, 10, 1, 5),
    ),
    ScanProfile(
        key="HTTP_SECURITY",
        version=1,
        operations=(Operation.HTTP_HEADERS, Operation.HTTP_REDIRECTS),
        impact=Impact.LOW,
        asset_types=_WEB_ASSETS,
        locations=frozenset({ExecutionLocation.CLOUD, ExecutionLocation.AGENT}),
        limits=Limits(180, 20, 10, 1, 5),
    ),
    ScanProfile(
        key="LIMITED_TCP_CONNECTIVITY",
        version=1,
        operations=(Operation.TCP_CONNECT,),
        impact=Impact.LOW,
        asset_types=_ALL_TECH_ASSETS,
        locations=frozenset({ExecutionLocation.CLOUD, ExecutionLocation.AGENT}),
        limits=Limits(300, 120, 5, 1, 20, ports=LIMITED_TCP_PORTS),
        requires_additional_approval=True,
    ),
    ScanProfile(
        key="WEB_PASSIVE_ANALYSIS",
        version=1,
        operations=(Operation.WEB_PASSIVE,),
        impact=Impact.LOW,
        asset_types=frozenset({AssetType.WEB_APPLICATION, AssetType.API}),
        locations=frozenset({ExecutionLocation.CLOUD}),
        limits=Limits(300, 180, 3, 1, 5),
        needs_hostname=True,
        feature_flag="zap_enabled",
    ),
    ScanProfile(
        key="INTERNAL_ASSET_DISCOVERY",
        version=1,
        operations=(Operation.DISCOVERY_SWEEP,),
        impact=Impact.LOW,
        asset_types=frozenset(),
        locations=frozenset({ExecutionLocation.AGENT}),
        limits=Limits(900, 600, 1, 256, 20, ports=DISCOVERY_PORTS),
        requires_additional_approval=True,
        network_target=True,
    ),
    # Sprint 05.1: read-only inventory of installed packages on the host where the local
    # agent runs (dpkg / rpm / apk databases, os-release). No network access, no
    # command text from the platform; the agent refuses a target that is not its own
    # host. Client consent required, like every profile that touches the inside.
    ScanProfile(
        key="SOFTWARE_INVENTORY_READONLY",
        version=1,
        operations=(Operation.INVENTORY_PACKAGES,),
        impact=Impact.PASSIVE,
        asset_types=frozenset({AssetType.SERVER}),
        locations=frozenset({ExecutionLocation.AGENT}),
        limits=Limits(300, 240, 1, 1, 1, max_items=20_000),
        requires_additional_approval=True,
    ),
)

PROFILES_BY_KEY: dict[str, ScanProfile] = {p.key: p for p in PROFILES}


def get_profile(key: str, version: int | None = None) -> ScanProfile | None:
    profile = PROFILES_BY_KEY.get(key)
    if profile is None or (version is not None and profile.version != version):
        return None
    return profile
