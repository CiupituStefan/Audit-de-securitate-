"""The current user's notifications and notification preferences (Sprint 03).

Strictly per user: every query filters on the authenticated user's id.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, Response, status
from sqlalchemy import ColumnElement, and_, func, literal, or_, select, update
from sqlalchemy.dialects.postgresql import insert

from app.api.deps import DB, Auth, CurrentAuth
from app.api.ratelimit import WriteLimit
from app.core.audit_domain import NotificationKind
from app.core.errors import not_found
from app.db.base import utcnow
from app.models import Audit, Notification, NotificationPreference
from app.schemas.notifications import (
    NotificationOut,
    NotificationPage,
    PreferenceItem,
    UnreadCount,
)
from app.services.notifications import preferences_for, render_notification

router = APIRouter(prefix="/notifications", tags=["notifications"], dependencies=[WriteLimit])


PLATFORM_KINDS = (
    NotificationKind.PERSON_REMOVAL_REQUESTED,
    NotificationKind.PERSON_REMOVAL_PREPARED,
    NotificationKind.PERSON_REMOVAL_BLOCKED,
    NotificationKind.PLATFORM_ADMIN_PROPOSED,
    NotificationKind.PLATFORM_ADMIN_CHANGED,
    NotificationKind.STORED_FILES_PROBLEM,
)
# About the person's own account (Sprint 21); no organisation is involved.
OWN_KINDS = (NotificationKind.RECOVERY_CODES_LOW, NotificationKind.PLATFORM_ADMIN_OFFERED)


def _own(auth: Auth) -> ColumnElement[bool]:
    """The caller's notifications that this session may show: only those of organisations
    the person still belongs to (R105) and the session opens (Sprint 13)."""
    mine = Notification.user_id == auth.user.id
    orgs = [m.organization_id for m in auth.memberships if m.is_active and m.organization.is_active]
    audits = select(Audit.id).where(
        or_(Audit.provider_organization_id.in_(orgs), Audit.client_organization_id.in_(orgs))
    )
    return and_(
        mine,
        or_(
            Notification.organization_id.in_(orgs),
            and_(Notification.organization_id.is_(None), Notification.audit_id.in_(audits)),
            Notification.kind.in_(OWN_KINDS),
            # About the platform itself (Sprint 19), for its administrators.
            and_(
                Notification.kind.in_(PLATFORM_KINDS),
                literal(auth.user.is_platform_admin and auth.user.is_active),
            ),
        ),
    )


def _visible(auth: Auth) -> ColumnElement[bool]:
    return and_(_own(auth), Notification.in_app.is_(True))


def _unread(db: DB, auth: Auth) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(Notification)
            .where(_visible(auth), Notification.read_at.is_(None))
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
    stmt = select(Notification).where(_visible(auth))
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
        unread=_unread(db, auth),
    )


@router.get("/unread-count", response_model=UnreadCount)
def unread_count(auth: CurrentAuth, db: DB) -> UnreadCount:
    return UnreadCount(unread=_unread(db, auth))


@router.post("/{notification_id}/read", status_code=status.HTTP_204_NO_CONTENT)
def mark_read(notification_id: uuid.UUID, auth: CurrentAuth, db: DB) -> Response:
    n = db.scalar(select(Notification).where(Notification.id == notification_id, _own(auth)))
    if n is None:
        raise not_found()
    if n.read_at is None:
        n.read_at = utcnow()
        db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/read-all", response_model=UnreadCount)
def mark_all_read(auth: CurrentAuth, db: DB) -> UnreadCount:
    db.execute(
        update(Notification)
        .where(_own(auth), Notification.read_at.is_(None))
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
