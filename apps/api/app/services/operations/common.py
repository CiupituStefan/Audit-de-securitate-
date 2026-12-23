"""Shared helpers for the operations services: sides, errors, optimistic concurrency,
idempotency keys and history rows."""

from __future__ import annotations

import re
import uuid
from typing import Any

from fastapi import Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.core.rbac import Permission
from app.models import Membership, User
from app.services.engagement_access import AuditAccess

_IDEMPOTENCY = re.compile(r"^[A-Za-z0-9_.:-]{8,100}$")


def err(code: str, http: int = status.HTTP_409_CONFLICT, **params: object) -> AppError:
    return AppError(code, http, None, **{k: str(v) for k, v in params.items()})


def side(access: AuditAccess) -> str:
    """``provider`` / ``client`` / ``platform`` (a dual member acts as provider)."""
    return access.side


def require_any(access: AuditAccess, db: Session, ctx: Any, *perms: Permission) -> Permission:
    for p in perms:
        if access.can(p):
            return p
    access.require(perms[0], db, ctx)  # records the denial and raises
    raise AssertionError  # pragma: no cover


def idempotency_key(request: Request) -> str | None:
    """Optional ``Idempotency-Key`` header: the same key from the same user on the same
    audit returns the first result instead of creating a duplicate."""
    raw = request.headers.get("idempotency-key")
    if raw is None:
        return None
    raw = raw.strip()
    if not _IDEMPOTENCY.match(raw):
        raise err("operations.invalid_idempotency_key", status.HTTP_422_UNPROCESSABLE_CONTENT)
    return raw


def check_version(current: int, expected: int | None) -> None:
    """Optimistic concurrency: a stale edit is refused instead of overwriting."""
    if expected is not None and expected != current:
        raise err("operations.stale_version", current=current, expected=expected)


def client_member(db: Session, org_id: uuid.UUID, user_id: uuid.UUID) -> User | None:
    """An active user with an active membership of ``org_id``."""
    return db.scalar(
        select(User)
        .join(Membership, Membership.user_id == User.id)
        .where(
            User.id == user_id,
            User.is_active.is_(True),
            Membership.organization_id == org_id,
            Membership.is_active.is_(True),
        )
    )


def clean_text(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value or None


def lock_idempotency(db: Session, scope: object, actor: uuid.UUID, key: str) -> None:
    """Serialise check-then-insert for one idempotency key: two concurrent requests with
    the same key wait for each other, and the second finds the first one's row."""
    db.execute(
        select(func.pg_advisory_xact_lock(func.hashtextextended(f"idem:{scope}:{actor}:{key}", 0)))
    )
