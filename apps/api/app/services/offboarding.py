"""The end of a relationship (Sprint 18).

Deactivating an organisation takes effect at once and stops everything technical (R98):
its queued and running tasks, its agents, and any new task of an audit it takes part in.
Nothing is deleted and nothing starts again by itself after a reactivation.

Before that, a platform administrator can plan the date: the client's administrators are
told, with the way to their own data (:func:`plan`). A date that passes changes nothing;
closing the access stays a decision.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import date, datetime

from fastapi import status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.audit_domain import AuditStatus, AuthorizationStatus, NotificationKind
from app.core.data_export import ACTIVE_EXPORT_STATUSES, EndingStatus, ExportEventKind
from app.core.errors import AppError
from app.core.rbac import Permission
from app.core.technical import LIVE_TASK_STATUSES, AgentStatus
from app.db.base import utcnow
from app.models import (
    Agent,
    Audit,
    AuditAuthorization,
    DataExport,
    DataExportEvent,
    Organization,
    ProviderClientLink,
    RelationshipEnding,
    TechnicalTask,
    User,
)
from app.services import notifications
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
    row = planned(db, org.id, lock=True)
    if row is not None:
        _close(row, EndingStatus.DONE, actor_user_id)
    return orchestrator.stop_for_organization(
        db, org.id, actor_user_id=actor_user_id, reason="The organisation was deactivated."
    )


# --- the planned end ----------------------------------------------------------------------


def planned(
    db: Session, organization_id: uuid.UUID, *, lock: bool = False
) -> RelationshipEnding | None:
    stmt = select(RelationshipEnding).where(
        RelationshipEnding.organization_id == organization_id,
        RelationshipEnding.status == EndingStatus.PLANNED.value,
    )
    return db.scalar(stmt.with_for_update() if lock else stmt)


def _close(row: RelationshipEnding, to: EndingStatus, actor_user_id: uuid.UUID) -> None:
    row.status = to.value
    row.closed_at = utcnow()
    row.closed_by_user_id = actor_user_id


def _tell(db: Session, org: Organization, row: RelationshipEnding, kind: NotificationKind) -> None:
    notifications.notify(
        db,
        notifications.org_users_with(db, org.id, Permission.CLIENT_DATA_EXPORT),
        kind,
        dedupe_key=f"{kind.value}:{row.id}",
        organization_id=org.id,
        params={"organization": org.name, "date": row.planned_on.isoformat()},
        link=f"/app/data-export?org={org.id}",
    )


def _lock(db: Session, org: Organization) -> None:
    db.refresh(org, with_for_update=True)
    if not org.is_active:
        raise AppError("organization.inactive", status.HTTP_409_CONFLICT)


def plan(db: Session, org: Organization, on: date, actor: User) -> RelationshipEnding:
    """Sets the date, or replaces it. Only the client's administrators are told."""
    _lock(db, org)
    if on < today():
        raise AppError("organization.ending_in_past", status.HTTP_422_UNPROCESSABLE_CONTENT)
    row = planned(db, org.id, lock=True)
    if row is not None:
        if row.planned_on == on:
            return row
        _close(row, EndingStatus.CANCELLED, actor.id)
        db.flush()
    row = RelationshipEnding(
        organization_id=org.id,
        planned_on=on,
        status=EndingStatus.PLANNED.value,
        created_by_user_id=actor.id,
        created_at=utcnow(),
    )
    db.add(row)
    db.flush()
    _tell(db, org, row, NotificationKind.RELATIONSHIP_ENDING)
    return row


def withdraw(db: Session, org: Organization, actor: User) -> RelationshipEnding | None:
    _lock(db, org)
    row = planned(db, org.id, lock=True)
    if row is not None:
        _close(row, EndingStatus.CANCELLED, actor.id)
        _tell(db, org, row, NotificationKind.RELATIONSHIP_CONTINUES)
    return row


@dataclass(frozen=True)
class LatestExport:
    """That it exists and was taken away; never what is in it."""

    ready_at: datetime | None
    downloaded: bool
    in_progress: bool


def latest_export(db: Session, organization_id: uuid.UUID) -> LatestExport:
    ready = db.execute(
        select(DataExport.id, DataExport.ready_at)
        .where(DataExport.organization_id == organization_id, DataExport.ready_at.is_not(None))
        .order_by(DataExport.ready_at.desc())
        .limit(1)
    ).first()
    running = db.scalar(
        select(func.count())
        .select_from(DataExport)
        .where(
            DataExport.organization_id == organization_id,
            DataExport.status.in_(ACTIVE_EXPORT_STATUSES),
        )
    )
    downloaded = ready is not None and bool(
        db.scalar(
            select(func.count())
            .select_from(DataExportEvent)
            .where(
                DataExportEvent.export_id == ready.id,
                DataExportEvent.kind == ExportEventKind.DOWNLOADED.value,
            )
        )
    )
    return LatestExport(ready.ready_at if ready else None, downloaded, bool(running))
