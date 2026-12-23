"""Role dashboards (Sprint 07): aggregated server-side, filtered by tenant and role."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter

from app.api.deps import DB, CurrentAuth
from app.core.errors import not_found
from app.core.rbac import TEAM_SCOPED_ROLES, Role
from app.db.base import utcnow
from app.schemas.operations import Counter, DashboardOut
from app.services import notifications
from app.services.operations import dashboards as dash

router = APIRouter(prefix="/dashboards", tags=["dashboards"])

_PROVIDER = {Role.ORG_ADMIN, Role.LEAD_AUDITOR, *TEAM_SCOPED_ROLES}
_CLIENT = {Role.CLIENT_ADMIN, Role.CLIENT_USER, Role.VIEWER}


def _roles(auth: CurrentAuth) -> set[Role]:
    return {m.role for m in auth.user.memberships if m.is_active and m.organization.is_active}


@router.get("/{kind}", response_model=DashboardOut)
def dashboard(
    kind: Literal["platform", "lead", "reviewer", "client"], auth: CurrentAuth, db: DB
) -> DashboardOut:
    roles = _roles(auth)
    limitations: list[str] = []
    if kind == "platform":
        if not auth.user.is_platform_admin:
            raise not_found()
        counters, items = dash.platform(db)
        if not notifications.email_channel_available():
            limitations.append("email_unavailable")
    elif kind == "lead":
        if not roles & {Role.ORG_ADMIN, Role.LEAD_AUDITOR}:
            raise not_found()
        counters, items = dash.lead(db, auth)
    elif kind == "reviewer":
        if not roles & _PROVIDER:
            raise not_found()
        counters, items = dash.reviewer(db, auth)
        limitations.append("contested_means_needs_review")
    else:
        if not roles & _CLIENT:
            raise not_found()
        counters, items = dash.client(db, auth)
    return DashboardOut(
        role=kind,
        generated_at=utcnow(),
        counters=[Counter(key=k, value=v) for k, v in counters.items()],
        items=items,
        limitations=limitations,
    )
