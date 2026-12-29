"""Authorization gate for active technical testing.

**No scanner is implemented in this release.** This module is the single place that
decides whether active testing *would* be permitted, so every future technical module
must call :func:`require_active_testing_allowed` before touching a target.

Active testing against an asset is allowed only when ALL of the following hold:

1. the audit is in an execution status (IN_PROGRESS or EVIDENCE_COLLECTION);
2. the audit has an APPROVED scope version;
3. an APPROVED, non-revoked authorization covers that exact scope version and is
   valid today (valid_from <= today <= valid_until);
4. the asset belongs to the audited client organisation;
5. the asset is explicitly listed in that authorization;
6. the asset has a technical identifier (IP address or hostname);
7. the identifier falls inside the declared networks/domains of the approved scope;
8. the identifier is not covered by an explicit exclusion;
9. (Sprint 03) the client has *proven control* of every identifier of the asset: a
   hostname must be covered by a domain verified through a DNS TXT challenge, an IP
   address must lie in a confirmed IP range attestation (see ``services.ownership``).
   Declaring an asset or a scope entry is never proof of ownership;
10. (Sprint 18, R98) both organisations of the audit are active.

Sprint 04 — technical execution. When an :class:`ExecutionRequest` is supplied (every
task creation, every executor claim, every start and every progress report), the gate
additionally checks the requesting user (active, permission ``technical:execute``,
assigned to the audit), the profile (known version, enabled, compatible location and
asset type, client consent when required), the target (public for cloud scanners,
approved range for agent discovery), the executor (active, same client organisation,
allowed for the audit and profile), emergency stops at every level, operational limits
and the task's own validity (not expired, still bound to the current authorization).
:func:`require_active_testing_allowed` remains the **only** place that grants
execution, and records every decision in the audit log (``technical.gate``).
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import TYPE_CHECKING, Literal, cast

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.core.audit_domain import (
    ACTIVE_TESTING_STATUSES,
    AuthorizationEffectiveStatus,
    AuthorizationStatus,
    ScopeStatus,
)
from app.core.config import get_settings
from app.core.context import RequestContext
from app.core.errors import AppError
from app.core.rbac import Permission
from app.core.technical import (
    LIVE_TASK_STATUSES,
    AgentStatus,
    ExecutionLocation,
    ExecutorKind,
    ScanProfile,
    get_profile,
)
from app.db.base import utcnow
from app.models import (
    Agent,
    Asset,
    Audit,
    AuditAuthorization,
    AuditScopeVersion,
    Membership,
    Organization,
    ProfileConsent,
    TechnicalTask,
    User,
)
from app.services import ownership
from app.services.audit import record_event
from app.services.technical import netpolicy
from app.services.technical.stops import active_stops

if TYPE_CHECKING:
    from app.models import UserSession


def today() -> date:
    return utcnow().date()


def effective_status(
    auth: AuditAuthorization, on: date | None = None
) -> AuthorizationEffectiveStatus:
    on = on or today()
    if auth.status == AuthorizationStatus.REVOKED:
        return AuthorizationEffectiveStatus.REVOKED
    if auth.status == AuthorizationStatus.DRAFT:
        return AuthorizationEffectiveStatus.DRAFT
    if on < auth.valid_from:
        return AuthorizationEffectiveStatus.NOT_YET_VALID
    if on > auth.valid_until:
        return AuthorizationEffectiveStatus.EXPIRED
    return AuthorizationEffectiveStatus.ACTIVE


def approved_scope(db: Session, audit_id: uuid.UUID) -> AuditScopeVersion | None:
    return db.scalar(
        select(AuditScopeVersion).where(
            AuditScopeVersion.audit_id == audit_id,
            AuditScopeVersion.status == ScopeStatus.APPROVED,
        )
    )


def active_authorization(
    db: Session, audit: Audit, scope: AuditScopeVersion | None, on: date | None = None
) -> AuditAuthorization | None:
    """Latest approved authorization valid today that covers ``scope``."""
    if scope is None:
        return None
    on = on or today()
    return db.scalar(
        select(AuditAuthorization)
        .where(
            AuditAuthorization.audit_id == audit.id,
            AuditAuthorization.status == AuthorizationStatus.APPROVED,
            AuditAuthorization.scope_version_id == scope.id,
            AuditAuthorization.valid_from <= on,
            AuditAuthorization.valid_until >= on,
        )
        .order_by(AuditAuthorization.version.desc())
        .limit(1)
    )


# ---------------------------------------------------------------------------
# Scope matching
# ---------------------------------------------------------------------------


def _networks(entries: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    out = []
    for e in entries:
        try:
            out.append(ipaddress.ip_network(e.strip(), strict=False))
        except ValueError:
            continue
    return out


def ip_in(ip: str, entries: list[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in _networks(entries))


def hostname_matches(hostname: str, pattern: str) -> bool:
    """``example.com`` matches exactly; ``*.example.com`` matches any subdomain."""
    host = hostname.strip().lower().rstrip(".")
    pat = pattern.strip().lower().rstrip(".")
    if not host or not pat:
        return False
    if pat.startswith("*."):
        return host.endswith(pat[1:]) and host != pat[2:]
    return host == pat


def hostname_in(hostname: str, entries: list[str]) -> bool:
    return any(hostname_matches(hostname, e) for e in entries)


# ---------------------------------------------------------------------------
# Gate evaluation
# ---------------------------------------------------------------------------


@dataclass
class GateCheck:
    code: str
    passed: bool


@dataclass
class GateResult:
    allowed: bool
    checks: list[GateCheck] = field(default_factory=list)
    scope_version_id: uuid.UUID | None = None
    authorization_id: uuid.UUID | None = None

    @property
    def failed(self) -> list[str]:
        return [c.code for c in self.checks if not c.passed]


Phase = Literal["eligibility", "create", "claim", "start", "progress"]


@dataclass
class ExecutionRequest:
    """Context of a technical execution decision (Sprint 04)."""

    phase: Phase
    profile_key: str
    profile_version: int | None
    location: ExecutionLocation
    requester_id: uuid.UUID | None
    # Destination agent (agent tasks) or the claiming cloud executor.
    executor: Agent | None = None
    task: TechnicalTask | None = None
    target_network: str | None = None


def organizations_active(db: Session, audit: Audit, *, lock: bool = False) -> bool:
    """Neither the audit firm nor the client was deactivated (R98), as the database says
    now, not as this session loaded it earlier. ``lock`` makes a deactivation in progress
    finish first: a task cannot be created behind its back."""
    ids = {audit.provider_organization_id, audit.client_organization_id}
    stmt = (
        select(Organization.id, Organization.is_active)
        .where(Organization.id.in_(ids))
        .order_by(Organization.id)
    )
    if lock:
        stmt = stmt.with_for_update(read=True)
    rows = db.execute(stmt).all()
    return len(rows) == len(ids) and all(active for _, active in rows)


def evaluate(
    db: Session,
    audit: Audit,
    asset: Asset | None = None,
    on: date | None = None,
    execution: ExecutionRequest | None = None,
) -> GateResult:
    on = on or today()
    checks: list[GateCheck] = []
    # First, because creating a task takes a lock here (see organizations_active).
    creating = execution is not None and execution.phase == "create"
    checks.append(GateCheck("organizations_active", organizations_active(db, audit, lock=creating)))
    scope = approved_scope(db, audit.id)
    authorization = active_authorization(db, audit, scope, on)

    checks.append(GateCheck("audit_status", audit.status in ACTIVE_TESTING_STATUSES))
    checks.append(GateCheck("scope_approved", scope is not None))
    checks.append(GateCheck("authorization_valid", authorization is not None))
    checks.append(GateCheck("organizations_active", both_active))

    if asset is not None:
        same_org = asset.organization_id == audit.client_organization_id
        checks.append(GateCheck("asset_same_organization", same_org))
        listed = authorization is not None and any(
            link.asset_id == asset.id for link in authorization.asset_links
        )
        checks.append(GateCheck("asset_authorized", listed))
        has_identifier = bool(asset.ip_address or asset.hostname)
        checks.append(GateCheck("asset_has_identifier", has_identifier))
        in_scope = excluded = False
        if scope is not None and has_identifier:
            in_scope = bool(
                (asset.ip_address and ip_in(asset.ip_address, scope.networks))
                or (asset.hostname and hostname_in(asset.hostname, scope.domains))
            )
            excluded = bool(
                (asset.ip_address and ip_in(asset.ip_address, scope.exclusions))
                or (asset.hostname and hostname_in(asset.hostname, scope.exclusions))
            )
        checks.append(GateCheck("asset_in_scope", in_scope))
        checks.append(
            GateCheck("asset_not_excluded", has_identifier and scope is not None and not excluded)
        )
        checks.append(
            GateCheck(
                "asset_control_verified",
                same_org
                and ownership.asset_control_verified(
                    db, audit.client_organization_id, asset.ip_address, asset.hostname
                ),
            )
        )

    if execution is not None:
        checks.extend(_execution_checks(db, audit, asset, scope, authorization, execution))

    return GateResult(
        allowed=all(c.passed for c in checks),
        checks=checks,
        scope_version_id=scope.id if scope else None,
        authorization_id=authorization.id if authorization else None,
    )


# ---------------------------------------------------------------------------
# Technical execution checks (Sprint 04)
# ---------------------------------------------------------------------------


def _requester_checks(db: Session, audit: Audit, requester_id: uuid.UUID | None) -> list[GateCheck]:
    # Imported here: engagement_access depends on the API layer's Auth type.
    from app.api.deps import Auth
    from app.services.engagement_access import AuditAccess, active_role_in, is_linked, team_role_of

    user = (
        db.scalar(
            select(User)
            .where(User.id == requester_id)
            .options(selectinload(User.memberships).selectinload(Membership.organization))
        )
        if requester_id is not None
        else None
    )
    active = user is not None and user.is_active
    permitted = assigned = False
    if user is not None and active:
        # The permission model only consults the user (never the session).
        auth = Auth(session=cast("UserSession", None), user=user)
        provider_role = active_role_in(auth, audit.provider_organization_id)
        client_role = active_role_in(auth, audit.client_organization_id)
        team_role = team_role_of(db, audit.id, user.id) if provider_role is not None else None
        linked = is_linked(db, audit.provider_organization_id, audit.client_organization_id)
        access = AuditAccess(auth, audit, provider_role, client_role, team_role, linked)
        permitted = provider_role is not None and access.can(Permission.TECHNICAL_EXECUTE)
        # The requester must personally work on this audit (lead or team member).
        assigned = user.id == audit.lead_auditor_id or team_role is not None
    return [
        GateCheck("requester_active", active),
        GateCheck("requester_permission", permitted),
        GateCheck("requester_assigned", assigned),
    ]


def _profile_checks(
    db: Session,
    audit: Audit,
    asset: Asset | None,
    profile: ScanProfile | None,
    ex: ExecutionRequest,
) -> list[GateCheck]:
    settings = get_settings()
    checks = [
        GateCheck("engine_enabled", settings.technical_engine_enabled),
        GateCheck("profile_known", profile is not None),
    ]
    if profile is None:
        return checks
    enabled = profile.feature_flag is None or bool(getattr(settings, profile.feature_flag, False))
    checks.append(GateCheck("profile_enabled", enabled))
    checks.append(GateCheck("profile_location", ex.location in profile.locations))
    if profile.network_target:
        checks.append(GateCheck("profile_target_type", asset is None and bool(ex.target_network)))
    else:
        checks.append(
            GateCheck(
                "profile_target_type",
                asset is not None
                and ex.target_network is None
                and asset.asset_type in profile.asset_types,
            )
        )
        if profile.needs_hostname:
            checks.append(GateCheck("profile_needs_hostname", bool(asset and asset.hostname)))
    if profile.requires_additional_approval:
        consent = db.scalar(
            select(ProfileConsent.id).where(
                ProfileConsent.audit_id == audit.id,
                ProfileConsent.client_organization_id == audit.client_organization_id,
                ProfileConsent.profile_key == profile.key,
                ProfileConsent.revoked_at.is_(None),
            )
        )
        checks.append(GateCheck("profile_client_consent", consent is not None))
    return checks


def _target_checks(
    db: Session,
    audit: Audit,
    asset: Asset | None,
    scope: AuditScopeVersion | None,
    profile: ScanProfile | None,
    ex: ExecutionRequest,
) -> list[GateCheck]:
    checks: list[GateCheck] = []
    if ex.location == ExecutionLocation.CLOUD and asset is not None and asset.ip_address:
        addr = netpolicy.parse_ip(asset.ip_address)
        checks.append(
            GateCheck(
                "cloud_target_public", addr is not None and netpolicy.is_cloud_target_allowed(addr)
            )
        )
    if ex.location == ExecutionLocation.AGENT and asset is not None and asset.ip_address:
        addr = netpolicy.parse_ip(asset.ip_address)
        checks.append(
            GateCheck(
                "target_not_forbidden", addr is not None and not netpolicy.always_forbidden(addr)
            )
        )
    if profile is not None and profile.network_target:
        checks.append(
            GateCheck(
                "network_target_approved",
                network_target_allowed(
                    db, audit, scope, ex.target_network, profile.limits.max_hosts
                ),
            )
        )
    return checks


def network_target_allowed(
    db: Session,
    audit: Audit,
    scope: AuditScopeVersion | None,
    target: str | None,
    max_hosts: int,
) -> bool:
    """A discovery range must be IPv4, small, inside the approved scope networks, inside a
    confirmed IP-range attestation of the client, and not wholly excluded."""
    if scope is None or not target:
        return False
    try:
        net = ipaddress.ip_network(target.strip(), strict=True)
    except ValueError:
        return False
    if net.version != 4 or net.num_addresses > max_hosts:
        return False
    if netpolicy.always_forbidden(net.network_address) or netpolicy.always_forbidden(
        net.broadcast_address
    ):
        return False
    in_scope = any(n.version == 4 and net.subnet_of(n) for n in _networks(scope.networks))
    attested = any(
        n.version == 4 and net.subnet_of(n)
        for n in ownership.confirmed_networks(db, audit.client_organization_id)
    )
    excluded = any(n.version == 4 and net.subnet_of(n) for n in _networks(scope.exclusions))
    return in_scope and attested and not excluded


def _executor_checks(
    audit: Audit, profile: ScanProfile | None, ex: ExecutionRequest
) -> list[GateCheck]:
    agent = ex.executor
    if agent is None:
        # Cloud tasks are created without an executor; one is bound at claim time.
        return [
            GateCheck(
                "executor_assigned",
                ex.location == ExecutionLocation.CLOUD and ex.phase in ("eligibility", "create"),
            )
        ]
    now = utcnow()
    expected_kind = (
        ExecutorKind.CLOUD if ex.location == ExecutionLocation.CLOUD else ExecutorKind.AGENT
    )
    org_ok = (
        agent.organization_id is None
        if agent.kind == ExecutorKind.CLOUD
        else agent.organization_id == audit.client_organization_id
    )
    return [
        GateCheck(
            "executor_active",
            agent.status == AgentStatus.ACTIVE
            and agent.revoked_at is None
            and agent.cert_serial is not None
            and agent.cert_not_after is not None
            and agent.cert_not_after > now,
        ),
        GateCheck("executor_kind", agent.kind == expected_kind),
        GateCheck("executor_organization", org_ok),
        GateCheck("executor_audit", agent.audit_id is None or agent.audit_id == audit.id),
        GateCheck(
            "executor_profile",
            profile is not None and profile.key in (agent.allowed_profiles or []),
        ),
    ]


def _task_checks(
    db: Session,
    audit: Audit,
    authorization: AuditAuthorization | None,
    scope: AuditScopeVersion | None,
    ex: ExecutionRequest,
) -> list[GateCheck]:
    settings = get_settings()
    checks: list[GateCheck] = []
    task = ex.task
    if ex.phase == "create":
        live = db.scalar(
            select(func.count())
            .select_from(TechnicalTask)
            .where(TechnicalTask.audit_id == audit.id, TechnicalTask.status.in_(LIVE_TASK_STATUSES))
        )
        today_count = db.scalar(
            select(func.count())
            .select_from(TechnicalTask)
            .where(
                TechnicalTask.audit_id == audit.id,
                TechnicalTask.created_at >= utcnow() - timedelta(days=1),
            )
        )
        checks.append(
            GateCheck(
                "operational_limits",
                (live or 0) < settings.technical_max_live_tasks_per_audit
                and (today_count or 0) < settings.technical_max_tasks_per_audit_per_day,
            )
        )
    if task is not None:
        checks.append(GateCheck("task_not_expired", task.expires_at > utcnow()))
        # A task stays bound to the authorization and scope version it was created
        # under: a revoked / replaced authorization makes it non-executable.
        checks.append(
            GateCheck(
                "task_authorization_current",
                authorization is not None
                and scope is not None
                and task.authorization_id == authorization.id
                and task.scope_version_id == scope.id,
            )
        )
    return checks


def _stop_checks(db: Session, audit: Audit, ex: ExecutionRequest) -> list[GateCheck]:
    stops = active_stops(
        db,
        organization_ids=(audit.provider_organization_id, audit.client_organization_id),
        audit_id=audit.id,
        executor_id=ex.executor.id if ex.executor else None,
        task_id=ex.task.id if ex.task else None,
    )
    return [GateCheck("no_emergency_stop", not stops)]


def _execution_checks(
    db: Session,
    audit: Audit,
    asset: Asset | None,
    scope: AuditScopeVersion | None,
    authorization: AuditAuthorization | None,
    ex: ExecutionRequest,
) -> list[GateCheck]:
    profile = get_profile(ex.profile_key, ex.profile_version)
    return [
        *_requester_checks(db, audit, ex.requester_id),
        *_profile_checks(db, audit, asset, profile, ex),
        *_target_checks(db, audit, asset, scope, profile, ex),
        *_executor_checks(audit, profile, ex),
        *_task_checks(db, audit, authorization, scope, ex),
        *_stop_checks(db, audit, ex),
    ]


def task_expiry(authorization_valid_until: date, now: datetime | None = None) -> datetime:
    """A task never outlives its authorization (end of the last valid day, UTC)."""
    now = now or utcnow()
    ttl = now + timedelta(minutes=get_settings().task_ttl_minutes)
    last = datetime.combine(
        authorization_valid_until + timedelta(days=1), datetime.min.time(), tzinfo=now.tzinfo
    )
    return min(ttl, last)


def require_active_testing_allowed(
    db: Session,
    audit: Audit,
    asset: Asset | None,
    execution: ExecutionRequest | None = None,
    *,
    ctx: RequestContext | None = None,
    raise_on_denial: bool = True,
) -> GateResult:
    """Mandatory entry point for any active technical test. Raises 403 if denied.

    Every decision taken with an execution context is written to the audit log as
    ``technical.gate`` (phase, profile, task, failed checks). Denials are committed
    immediately so they survive the rollback of the refused request.
    """
    if asset is None and (execution is None or not execution.target_network):
        raise AppError("testing.not_authorized", status.HTTP_403_FORBIDDEN)
    result = evaluate(db, audit, asset, execution=execution)
    if execution is not None:
        record_event(
            db,
            action="technical.gate",
            outcome="success" if result.allowed else "denied",
            ctx=ctx,
            actor_user_id=execution.requester_id if execution.phase == "create" else None,
            organization_id=audit.provider_organization_id,
            target_type="technical_task" if execution.task else "audit",
            target_id=execution.task.id if execution.task else audit.id,
            details={
                "audit_id": str(audit.id),
                "phase": execution.phase,
                "profile": execution.profile_key,
                "location": execution.location.value,
                "asset_id": str(asset.id) if asset else None,
                "target_network": execution.target_network,
                "executor_id": str(execution.executor.id) if execution.executor else None,
                "failed_checks": result.failed,
            },
            commit=not result.allowed,
        )
    if not result.allowed and raise_on_denial:
        raise AppError("testing.not_authorized", status.HTTP_403_FORBIDDEN)
    return result
