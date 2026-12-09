"""The current user's notifications and notification preferences (Sprint 03).

Strictly per user: every query filters on the authenticated user's id.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, Response, status
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert

from app.api.deps import DB, CurrentAuth
from app.api.ratelimit import WriteLimit
from app.core.audit_domain import NotificationKind
from app.core.errors import not_found
from app.db.base import utcnow
from app.models import Notification, NotificationPreference
from app.schemas.notifications import (
    NotificationOut,
    NotificationPage,
    PreferenceItem,
    UnreadCount,
)
from app.services.notifications import preferences_for, render_notification

router = APIRouter(prefix="/notifications", tags=["notifications"], dependencies=[WriteLimit])


def _visible(user_id: uuid.UUID):  # type: ignore[no-untyped-def]
    return (Notification.user_id == user_id) & Notification.in_app.is_(True)


def _unread(db: DB, user_id: uuid.UUID) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(Notification)
            .where(_visible(user_id), Notification.read_at.is_(None))
        )
        or 0
    )


@router.get("", response_model=NotificationPage)
def list_notifications(
    auth: CurrentAuth,
    db: DB,
    unread_only: bool = False,
    limit: Annotated[int, Query(ge=1, le=100)] = 30,
    before: Annotated[uuid.UUID | None, Query()] = None,
) -> NotificationPage:
    stmt = select(Notification).where(_visible(auth.user.id))
    if unread_only:
        stmt = stmt.where(Notification.read_at.is_(None))
    if before is not None:
        anchor = db.get(Notification, before)
        if anchor is not None and anchor.user_id == auth.user.id:
            stmt = stmt.where(Notification.created_at < anchor.created_at)
    rows = db.scalars(stmt.order_by(Notification.created_at.desc(), Notification.id).limit(limit))
    return NotificationPage(
        items=[
            NotificationOut(
                id=n.id,
                kind=n.kind,
                text=render_notification(n.kind, auth.user.locale, n.params),
                params=n.params,
                audit_id=n.audit_id,
                link=n.link,
                read_at=n.read_at,
                created_at=n.created_at,
            )
            for n in rows
        ],
        unread=_unread(db, auth.user.id),
    )


@router.get("/unread-count", response_model=UnreadCount)
def unread_count(auth: CurrentAuth, db: DB) -> UnreadCount:
    return UnreadCount(unread=_unread(db, auth.user.id))


@router.post("/{notification_id}/read", status_code=status.HTTP_204_NO_CONTENT)
def mark_read(notification_id: uuid.UUID, auth: CurrentAuth, db: DB) -> Response:
    n = db.get(Notification, notification_id)
    if n is None or n.user_id != auth.user.id:
        raise not_found()
    if n.read_at is None:
        n.read_at = utcnow()
        db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/read-all", response_model=UnreadCount)
def mark_all_read(auth: CurrentAuth, db: DB) -> UnreadCount:
    db.execute(
        update(Notification)
        .where(Notification.user_id == auth.user.id, Notification.read_at.is_(None))
        .values(read_at=utcnow())
    )
    db.commit()
    return UnreadCount(unread=0)


@router.get("/preferences", response_model=list[PreferenceItem])
def get_preferences(auth: CurrentAuth, db: DB) -> list[PreferenceItem]:
    prefs = preferences_for(db, auth.user.id)
    return [PreferenceItem(kind=k, in_app=prefs[k][0], email=prefs[k][1]) for k in NotificationKind]


@router.put("/preferences", response_model=list[PreferenceItem])
def put_preferences(body: list[PreferenceItem], auth: CurrentAuth, db: DB) -> list[PreferenceItem]:
    for item in body:
        db.execute(
            insert(NotificationPreference)
            .values(user_id=auth.user.id, kind=item.kind, in_app=item.in_app, email=item.email)
            .on_conflict_do_update(
                index_elements=["user_id", "kind"],
                set_={"in_app": item.in_app, "email": item.email},
            )
        )
    db.commit()
    return get_preferences(auth, db)
