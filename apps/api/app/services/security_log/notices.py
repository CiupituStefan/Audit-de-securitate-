"""The few events of the log that the administrators are told about when they happen.

Told to every administrator of each organisation the event is about, whoever did it: if
an administrator's account was taken over, they are the one who has to know. Only the
person it happened to is left out (they get their own e-mail about it).

A notice says what happened. Whether it was expected, the reader knows and the platform
does not.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

from sqlalchemy import exists, func, or_, select
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind
from app.core.config import get_settings
from app.core.security_log import DOWNLOADS
from app.db.base import utcnow
from app.models import AuditEvent, AuditEventOrganization, Membership, Organization, User
from app.services import administrators, notifications
from app.services.security_log.about import as_uuid

LINK = "/app/security-log"


def tell(db: Session, event: AuditEvent) -> None:
    """Called for every event, in its transaction; most need nothing."""
    if event.outcome != "success":
        return
    if event.action == "admin.user_mfa_reset":
        _about_person(db, event, as_uuid(event.target_id), NotificationKind.MEMBER_MFA_RESET)
    elif event.action == "auth.account_locked":
        _about_person(db, event, event.actor_user_id, NotificationKind.MEMBER_ACCOUNT_LOCKED)
    elif event.action == "user.name_change":
        changed = {k: event.details.get(k) for k in ("from", "to")}
        _about_person(db, event, event.actor_user_id, NotificationKind.MEMBER_NAME_CHANGED, changed)
    elif event.action == "user.email_change":
        _about_person(db, event, event.actor_user_id, NotificationKind.MEMBER_EMAIL_CHANGED)
    elif event.action in DOWNLOADS:
        _downloads(db, event)
    elif _makes_administrator(db, event):
        _about_person(db, event, as_uuid(event.target_id), NotificationKind.ADMIN_ADDED)


def _makes_administrator(db: Session, event: AuditEvent) -> bool:
    details = event.details
    if event.action in ("invitation.create", "membership.create"):
        return details.get("role") in administrators.ADMIN_ROLES
    if event.action not in ("membership.update", "membership.reactivate"):
        return False
    changes = details.get("changes", {})
    if changes.get("role", {}).get("to") in administrators.ADMIN_ROLES:
        return changes.get("is_active", {}).get("to") is not False
    if changes.get("is_active", {}).get("to") is not True or "role" in changes:
        return False
    with db.no_autoflush:
        role = db.scalar(
            select(Membership.role).where(
                Membership.organization_id == event.organization_id,
                Membership.user_id == as_uuid(event.target_id),
            )
        )
    return role in administrators.ADMIN_ROLES


def _organizations(event: AuditEvent) -> list[uuid.UUID]:
    return [o for o in (event.organization_id, *(a.organization_id for a in event.about)) if o]


def _administrators(db: Session, org_id: uuid.UUID) -> list[User]:
    return list(
        db.scalars(
            select(User)
            .join(Membership, Membership.user_id == User.id)
            .where(
                Membership.organization_id == org_id,
                Membership.is_active.is_(True),
                Membership.role.in_(administrators.ADMIN_ROLES),
                User.is_active.is_(True),
            )
        )
    )


def _tell(
    db: Session,
    org_id: uuid.UUID,
    kind: NotificationKind,
    person: User,
    key: str,
    *,
    but: uuid.UUID | None = None,
    params: dict[str, object] | None = None,
) -> None:
    org = db.get(Organization, org_id)
    notifications.notify(
        db,
        [u for u in _administrators(db, org_id) if u.id != but],
        kind,
        dedupe_key=f"{kind.value}:{org_id}:{person.id}:{key}",
        organization_id=org_id,
        params={
            "organization": org.name if org else "",
            "name": person.full_name,
            **(params or {}),
        },
        link=LINK,
    )


def _about_person(
    db: Session,
    event: AuditEvent,
    user_id: uuid.UUID | None,
    kind: NotificationKind,
    params: dict[str, object] | None = None,
) -> None:
    with db.no_autoflush:
        person = db.get(User, user_id) if user_id else None
        if person is None:
            return
        # An account may be locked many times in a day; once is enough to go and look.
        locked = kind == NotificationKind.MEMBER_ACCOUNT_LOCKED
        now = utcnow()
        key = now.date().isoformat() if locked else now.isoformat()
        for org_id in _organizations(event):
            _tell(db, org_id, kind, person, key, but=person.id, params=params)


def _downloads(db: Session, event: AuditEvent) -> None:
    """Counted for each organisation among the files it is shown, so that no other
    organisation's files are told of. Once a day for one person."""
    if event.actor_user_id is None:
        return
    s = get_settings()
    now = utcnow()
    recent = (
        select(func.count())
        .select_from(AuditEvent)
        .where(
            AuditEvent.actor_user_id == event.actor_user_id,
            AuditEvent.occurred_at > now - timedelta(minutes=s.many_downloads_minutes),
            AuditEvent.action.in_(sorted(DOWNLOADS)),
            AuditEvent.outcome == "success",
        )
    )
    with db.no_autoflush:
        # This one is not in the database yet.
        if (db.scalar(recent) or 0) + 1 < s.many_downloads_files:
            return
        person = db.get(User, event.actor_user_id)
        if person is None:
            return
        for org_id in _organizations(event):
            theirs = recent.where(
                or_(
                    AuditEvent.organization_id == org_id,
                    exists().where(
                        AuditEventOrganization.event_id == AuditEvent.id,
                        AuditEventOrganization.organization_id == org_id,
                    ),
                )
            )
            files = (db.scalar(theirs) or 0) + 1
            if files < s.many_downloads_files:
                continue
            _tell(
                db,
                org_id,
                NotificationKind.MANY_DOWNLOADS,
                person,
                now.date().isoformat(),
                params={
                    "files": files,
                    "minutes": s.many_downloads_minutes,
                    # An organisation is not told which administrator of the platform.
                    **({"by": "platform_admin", "name": ""} if event.by_platform_admin else {}),
                },
            )
