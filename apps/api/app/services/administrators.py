"""Sprint 19 (R106): an organisation keeps an administrator who can act.

Without one nobody at a client can approve a scope or an authorisation, and nobody can
invite a replacement. Every change that could take the last one away — the role, the
membership, the whole account — locks the organisation
first: two administrators who deactivate each other at the same moment wait for one
another, and the second is refused.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.core.rbac import Role
from app.models import Membership, Organization, User

ADMIN_ROLES: frozenset[Role] = frozenset({Role.ORG_ADMIN, Role.CLIENT_ADMIN})
REASON_MIN = 10


def without_admin(
    db: Session, org_ids: Iterable[uuid.UUID], *, except_user: uuid.UUID | None = None
) -> set[uuid.UUID]:
    """Which of these organisations have no administrator with an active account."""
    ids = set(org_ids)
    stmt = (
        select(Membership.organization_id)
        .join(User, User.id == Membership.user_id)
        .where(
            Membership.organization_id.in_(ids),
            Membership.role.in_(ADMIN_ROLES),
            Membership.is_active.is_(True),
            User.is_active.is_(True),
        )
        .distinct()
    )
    if except_user is not None:
        stmt = stmt.where(Membership.user_id != except_user)
    return ids - set(db.scalars(stmt))


def last_in(db: Session, user_id: uuid.UUID, *, lock: bool = False) -> list[Organization]:
    """The active organisations in which this person is the only administrator left."""
    stmt = (
        select(Organization)
        .join(Membership, Membership.organization_id == Organization.id)
        .where(
            Membership.user_id == user_id,
            Membership.role.in_(ADMIN_ROLES),
            Membership.is_active.is_(True),
            Organization.is_active.is_(True),
        )
        .order_by(Organization.id)
    )
    if lock:
        stmt = stmt.with_for_update(of=Organization, key_share=True)
    orgs = list(db.scalars(stmt))
    alone = without_admin(db, [o.id for o in orgs], except_user=user_id)
    return [o for o in orgs if o.id in alone]


def lock(db: Session, org_id: uuid.UUID) -> None:
    db.execute(
        select(Organization.id).where(Organization.id == org_id).with_for_update(key_share=True)
    )


def emergency(reason: str | None, *, platform_admin: bool, code: str, **params: str) -> str:
    """The reason with which a platform administrator goes on; anybody else is refused."""
    text = (reason or "").strip()
    if not platform_admin or not text:
        raise AppError(code, status.HTTP_409_CONFLICT, None, **params)
    return text
