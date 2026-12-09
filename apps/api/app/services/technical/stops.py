"""Emergency stops (Sprint 04): task / audit / agent / organisation / platform."""

from __future__ import annotations

import uuid
from collections.abc import Iterable

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.core.technical import StopScope
from app.models import EmergencyStop


def active_stops(
    db: Session,
    *,
    organization_ids: Iterable[uuid.UUID] = (),
    audit_id: uuid.UUID | None = None,
    executor_id: uuid.UUID | None = None,
    task_id: uuid.UUID | None = None,
) -> list[EmergencyStop]:
    """Every non-lifted stop that applies to the given execution context."""
    clauses = [EmergencyStop.scope == StopScope.PLATFORM]
    orgs = [o for o in organization_ids if o is not None]
    if orgs:
        clauses.append(
            and_(EmergencyStop.scope == StopScope.ORGANIZATION, EmergencyStop.target_id.in_(orgs))
        )
    for scope, target in (
        (StopScope.AUDIT, audit_id),
        (StopScope.AGENT, executor_id),
        (StopScope.TASK, task_id),
    ):
        if target is not None:
            clauses.append(and_(EmergencyStop.scope == scope, EmergencyStop.target_id == target))
    return list(
        db.scalars(
            select(EmergencyStop)
            .where(EmergencyStop.lifted_at.is_(None), or_(*clauses))
            .order_by(EmergencyStop.created_at)
        )
    )
