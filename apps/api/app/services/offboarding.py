"""The end of a relationship (Sprint 18).

Deactivating an organisation takes effect at once and stops everything technical (R98):
its queued and running tasks, its agents, and any new task of an audit it takes part in.
Nothing is deleted and nothing starts again by itself after a reactivation.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.audit_domain import AuditStatus, AuthorizationStatus
from app.core.technical import LIVE_TASK_STATUSES, AgentStatus
from app.models import (
    Agent,
    Audit,
    AuditAuthorization,
    Organization,
    ProviderClientLink,
    TechnicalTask,
)
from app.services.technical import orchestrator
from app.services.testing_gate import today

ENDED = (AuditStatus.COMPLETED, AuditStatus.CANCELLED)


@dataclass(frozen=True)
class Impact:
    """What is still going on for an organisation."""

    open_audits: int
    valid_authorizations: int
    active_agents: int
    live_tasks: int
    active_links: int


def impact(db: Session, org: Organization) -> Impact:
    def count(model: type, *where: object) -> int:
        stmt = select(func.count()).select_from(model).where(*where)  # type: ignore[arg-type]
        return db.scalar(stmt) or 0

    mine = or_(Audit.client_organization_id == org.id, Audit.provider_organization_id == org.id)
    return Impact(
        open_audits=count(Audit, mine, Audit.status.not_in(ENDED)),
        valid_authorizations=db.scalar(
            select(func.count())
            .select_from(AuditAuthorization)
            .join(Audit, Audit.id == AuditAuthorization.audit_id)
            .where(
                mine,
                AuditAuthorization.status == AuthorizationStatus.APPROVED,
                AuditAuthorization.valid_until >= today(),
            )
        )
        or 0,
        active_agents=count(
            Agent, Agent.organization_id == org.id, Agent.status == AgentStatus.ACTIVE
        ),
        live_tasks=count(
            TechnicalTask,
            TechnicalTask.status.in_(LIVE_TASK_STATUSES),
            or_(
                TechnicalTask.client_organization_id == org.id,
                TechnicalTask.provider_organization_id == org.id,
            ),
        ),
        active_links=count(
            ProviderClientLink,
            ProviderClientLink.revoked_at.is_(None),
            or_(
                ProviderClientLink.client_organization_id == org.id,
                ProviderClientLink.provider_organization_id == org.id,
            ),
        ),
    )


def on_deactivated(db: Session, org: Organization, actor_user_id: uuid.UUID) -> int:
    """In the transaction that deactivates ``org``. Returns how many tasks were stopped.

    The flush locks the organisation's row first: a task being created waits for it and
    is then refused by the gate; a task being handed out or started holds its own row,
    and is stopped here as soon as that is done."""
    db.flush()
    return orchestrator.stop_for_organization(
        db, org.id, actor_user_id=actor_user_id, reason="The organisation was deactivated."
    )
