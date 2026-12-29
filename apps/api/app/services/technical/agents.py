"""Agent Management Service (Sprint 04): registration tokens, enrolment, certificates,
heartbeat, revocation.

Registration flow:

1. an administrator creates a token: shown **once**, stored only as SHA-256, single
   use, expiring, bound to one organisation (or to the platform for cloud scanners),
   optionally to one audit and to an explicit list of profiles;
2. the executor generates its private key locally and sends a CSR with the token;
3. the server verifies the token, creates the agent, issues an individual short-lived
   client certificate (SAN ``urn:cyberaudit:agent:<id>``) and burns the token;
4. every step is written to the audit log.

The private key never leaves the executor; the server keeps only the certificate
serial and expiry.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.context import RequestContext
from app.core.errors import AppError
from app.core.security import hash_token, new_token
from app.core.technical import (
    PROFILES_BY_KEY,
    AgentStatus,
    ExecutionLocation,
    ExecutorKind,
    StopScope,
)
from app.db.base import utcnow
from app.models import Agent, AgentRegistrationToken, AuditEvent, Organization
from app.services.audit import record_event
from app.services.technical import orchestrator, pki

TOKEN_PREFIX = "car_"  # noqa: S105 - public prefix of agent registration tokens


def allowed_profiles_for(kind: ExecutorKind, requested: list[str]) -> list[str]:
    location = ExecutionLocation.CLOUD if kind == ExecutorKind.CLOUD else ExecutionLocation.AGENT
    out: list[str] = []
    for key in requested:
        profile = PROFILES_BY_KEY.get(key)
        if profile is None or location not in profile.locations:
            raise AppError(
                "technical.profile_not_allowed_for_executor",
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                profile=key,
            )
        if key not in out:
            out.append(key)
    if not out:
        raise AppError("technical.profiles_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    return out


def create_registration_token(
    db: Session,
    ctx: RequestContext,
    *,
    kind: ExecutorKind,
    organization_id: uuid.UUID | None,
    audit_id: uuid.UUID | None,
    name: str,
    allowed_profiles: list[str],
    actor_user_id: uuid.UUID,
) -> tuple[str, AgentRegistrationToken]:
    profiles = allowed_profiles_for(kind, allowed_profiles)
    plain = TOKEN_PREFIX + new_token(32)
    row = AgentRegistrationToken(
        token_hash=hash_token(plain),
        kind=kind,
        organization_id=organization_id,
        audit_id=audit_id,
        name=name,
        allowed_profiles=profiles,
        expires_at=utcnow() + timedelta(minutes=get_settings().agent_registration_token_minutes),
        created_by_user_id=actor_user_id,
    )
    db.add(row)
    db.flush()
    record_event(
        db,
        action="agent.registration_token_create",
        outcome="success",
        ctx=ctx,
        actor_user_id=actor_user_id,
        organization_id=organization_id,
        target_type="agent_registration_token",
        target_id=row.id,
        details={
            "kind": kind.value,
            "audit_id": str(audit_id) if audit_id else None,
            "profiles": profiles,
            "expires_at": row.expires_at.isoformat(),
        },
    )
    return plain, row


def _enroll_failure(
    db: Session, ctx: RequestContext, reason: str, token_id: uuid.UUID | None
) -> AppError:
    record_event(
        db,
        action="agent.enroll",
        outcome="failure",
        ctx=ctx,
        target_type="agent_registration_token",
        target_id=token_id,
        details={"reason": reason},
        commit=True,
    )
    return AppError("agent.enrollment_failed", status.HTTP_401_UNAUTHORIZED)


def enroll(
    db: Session,
    ctx: RequestContext,
    *,
    token: str,
    csr_pem: str,
    hostname: str | None,
    os_info: str | None,
    version: str | None,
) -> tuple[Agent, pki.AgentCertificate]:
    row = db.scalar(
        select(AgentRegistrationToken)
        .where(AgentRegistrationToken.token_hash == hash_token(token.strip()))
        .with_for_update()
    )
    now = utcnow()
    if row is None:
        db.rollback()
        raise _enroll_failure(db, ctx, "token_unknown", None)
    if row.used_at is not None:
        token_id = row.id
        db.rollback()
        raise _enroll_failure(db, ctx, "token_already_used", token_id)
    if row.revoked_at is not None or row.expires_at <= now:
        token_id = row.id
        db.rollback()
        raise _enroll_failure(db, ctx, "token_expired", token_id)
    if row.organization_id is not None and not db.scalar(
        select(Organization.is_active).where(Organization.id == row.organization_id)
    ):
        token_id = row.id
        db.rollback()
        raise _enroll_failure(db, ctx, "organization_inactive", token_id)
    agent = Agent(
        id=uuid.uuid4(),
        kind=row.kind,
        organization_id=row.organization_id,
        audit_id=row.audit_id,
        name=row.name,
        allowed_profiles=list(row.allowed_profiles),
        status=AgentStatus.ACTIVE,
        hostname=(hostname or "")[:253] or None,
        os_info=(os_info or "")[:120] or None,
        version=(version or "")[:40] or None,
        registered_by_user_id=row.created_by_user_id,
        last_seen_ip=ctx.ip_address,
    )
    try:
        cert = pki.issue_certificate(csr_pem, agent.id)
    except pki.PkiError as exc:
        token_id = row.id
        db.rollback()
        raise _enroll_failure(db, ctx, str(exc), token_id) from exc
    agent.cert_serial = cert.serial
    agent.cert_not_after = cert.not_after
    db.add(agent)
    db.flush()
    row.used_at = now
    row.agent_id = agent.id
    record_event(
        db,
        action="agent.enroll",
        outcome="success",
        ctx=ctx,
        organization_id=agent.organization_id,
        target_type="agent",
        target_id=agent.id,
        details={
            "kind": agent.kind.value,
            "token_id": str(row.id),
            "cert_serial": cert.serial,
            "cert_not_after": cert.not_after.isoformat(),
            "version": agent.version,
        },
    )
    db.commit()
    return agent, cert


def renew_certificate(
    db: Session, ctx: RequestContext, agent: Agent, csr_pem: str
) -> pki.AgentCertificate:
    try:
        cert = pki.issue_certificate(csr_pem, agent.id)
    except pki.PkiError as exc:
        raise AppError("agent.csr_invalid", status.HTTP_422_UNPROCESSABLE_CONTENT) from exc
    previous = agent.cert_serial
    agent.cert_serial = cert.serial  # the previous certificate stops working immediately
    agent.cert_not_after = cert.not_after
    record_event(
        db,
        action="agent.certificate_renew",
        outcome="success",
        ctx=ctx,
        organization_id=agent.organization_id,
        target_type="agent",
        target_id=agent.id,
        details={"previous_serial": previous, "cert_serial": cert.serial},
    )
    db.commit()
    return cert


def heartbeat(
    db: Session,
    agent: Agent,
    *,
    ip: str | None,
    version: str | None,
    hostname: str | None,
    os_info: str | None,
) -> None:
    now = utcnow()
    if agent.last_heartbeat_at is not None and not is_online(agent, now):
        # Sprint 04.2: back after an offline period (gap visible in the audit log).
        record_event(
            db,
            action="agent.online",
            outcome="success",
            organization_id=agent.organization_id,
            target_type="agent",
            target_id=agent.id,
            details={
                "kind": agent.kind.value,
                "offline_since": agent.last_heartbeat_at.isoformat(),
                "seconds_offline": int((now - agent.last_heartbeat_at).total_seconds()),
            },
        )
    agent.last_heartbeat_at = now
    agent.last_seen_ip = ip
    if version:
        agent.version = version[:40]
    if hostname:
        agent.hostname = hostname[:253]
    if os_info:
        agent.os_info = os_info[:120]
    db.commit()


def is_online(agent: Agent, now: datetime | None = None) -> bool:
    if agent.status != AgentStatus.ACTIVE or agent.last_heartbeat_at is None:
        return False
    now = now or utcnow()
    return (
        now - agent.last_heartbeat_at
    ).total_seconds() <= get_settings().agent_offline_after_seconds


def report_offline(db: Session, *, now: datetime | None = None) -> int:
    """Record ``agent.offline`` once per offline period (Celery beat, Sprint 04.2).

    An agent is offline when it has not sent a heartbeat for
    ``agent_offline_after_seconds``; the event is written once, the first time the
    maintenance job sees it, and ``agent.online`` is written when it comes back.
    """
    now = now or utcnow()
    threshold = now - timedelta(seconds=get_settings().agent_offline_after_seconds)
    n = 0
    for agent in db.scalars(
        select(Agent).where(
            Agent.status == AgentStatus.ACTIVE,
            Agent.last_heartbeat_at.is_not(None),
            Agent.last_heartbeat_at < threshold,
        )
    ):
        assert agent.last_heartbeat_at is not None
        already = db.scalar(
            select(AuditEvent.id).where(
                AuditEvent.action == "agent.offline",
                AuditEvent.target_id == str(agent.id),
                AuditEvent.occurred_at >= agent.last_heartbeat_at,
            )
        )
        if already is not None:
            continue
        record_event(
            db,
            action="agent.offline",
            outcome="failure",
            organization_id=agent.organization_id,
            target_type="agent",
            target_id=agent.id,
            details={
                "kind": agent.kind.value,
                "last_heartbeat_at": agent.last_heartbeat_at.isoformat(),
                "offline_after_seconds": get_settings().agent_offline_after_seconds,
            },
        )
        n += 1
    return n


def revoke(
    db: Session,
    ctx: RequestContext,
    agent: Agent,
    *,
    actor_user_id: uuid.UUID,
    actor_organization_id: uuid.UUID | None,
    reason: str,
) -> int:
    """Revoke the agent's identity and stop every live task delivered to it."""
    if agent.status == AgentStatus.REVOKED:
        raise AppError("agent.already_revoked", status.HTTP_409_CONFLICT)
    now = utcnow()
    agent.status = AgentStatus.REVOKED
    agent.revoked_at = now
    agent.revoked_by_user_id = actor_user_id
    agent.revocation_reason = reason
    agent.cert_serial = None  # the certificate no longer matches any agent
    _, stopped = orchestrator.create_stop(
        db,
        ctx,
        scope=StopScope.AGENT,
        target_id=agent.id,
        reason=f"agent revoked: {reason}",
        actor_user_id=actor_user_id,
        actor_organization_id=actor_organization_id,
    )
    record_event(
        db,
        action="agent.revoke",
        outcome="success",
        ctx=ctx,
        actor_user_id=actor_user_id,
        organization_id=agent.organization_id or actor_organization_id,
        target_type="agent",
        target_id=agent.id,
        details={"reason": reason, "stopped_tasks": stopped},
    )
    return stopped
