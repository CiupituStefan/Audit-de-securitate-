"""Audit calendar (Sprint 07).

* Times are stored in UTC with the event's explicit IANA time zone (validated with
  ``zoneinfo``); the UI shows them in that zone.
* Meetings must not overlap for any attendee, across all audits: the check runs under
  per-attendee transaction advisory locks, so two concurrent bookings cannot both pass.
* Every change (create, reschedule, edit, cancel) is appended to
  ``calendar_event_history``; events are cancelled, never deleted.
* Visibility: ``team`` events are seen by the provider only; ``engagement`` events also
  by the audited client. Attendees must be active team members, or (engagement events)
  active members of the client organisation.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind
from app.core.errors import AppError
from app.core.operations import (
    MEETING_KINDS,
    CalendarEventKind,
    CalendarEventStatus,
    CalendarVisibility,
)
from app.models import (
    Audit,
    CalendarAttendee,
    CalendarEvent,
    CalendarEventHistory,
    Membership,
    User,
)
from app.services import notifications
from app.services.operations import team as team_ops
from app.services.operations.common import client_member, err, lock_idempotency

MAX_DURATION = timedelta(days=14)
_ZONES: frozenset[str] | None = None


def validate_timezone(name: str) -> str:
    global _ZONES
    if _ZONES is None:
        _ZONES = frozenset(available_timezones())
    if name not in _ZONES:
        raise err("calendar.invalid_timezone", status.HTTP_422_UNPROCESSABLE_CONTENT)
    try:
        ZoneInfo(name)
    except ZoneInfoNotFoundError:
        raise err("calendar.invalid_timezone", status.HTTP_422_UNPROCESSABLE_CONTENT) from None
    return name


def _history(
    db: Session,
    event: CalendarEvent,
    action: str,
    actor: uuid.UUID | None,
    side: str,
    *,
    note: str | None = None,
    details: dict[str, Any] | None = None,
    from_status: str | None = None,
    to_status: str | None = None,
) -> None:
    db.add(
        CalendarEventHistory(
            event_id=event.id,
            action=action,
            actor_user_id=actor,
            actor_side=side,
            note=note,
            details=details or {},
            from_status=from_status,
            to_status=to_status,
        )
    )


def _check_period(
    kind: CalendarEventKind, starts_at: datetime, ends_at: datetime | None
) -> datetime:
    if starts_at.tzinfo is None:
        raise err("calendar.timezone_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    if kind in MEETING_KINDS:
        if ends_at is None or ends_at <= starts_at:
            raise err("calendar.invalid_period", status.HTTP_422_UNPROCESSABLE_CONTENT)
        if ends_at - starts_at > MAX_DURATION:
            raise err("calendar.too_long", status.HTTP_422_UNPROCESSABLE_CONTENT)
        return ends_at
    # Deadlines and milestones are points in time.
    return starts_at


def _attendees(
    db: Session, audit: Audit, visibility: CalendarVisibility, user_ids: Iterable[uuid.UUID]
) -> list[User]:
    users: list[User] = []
    for uid in dict.fromkeys(user_ids):
        if team_ops.is_active_member(db, audit.id, uid):
            user = db.get(User, uid)
        elif visibility == CalendarVisibility.ENGAGEMENT:
            user = client_member(db, audit.client_organization_id, uid)
        else:
            user = None
        if user is None or not user.is_active:
            raise err("calendar.invalid_attendee", status.HTTP_422_UNPROCESSABLE_CONTENT)
        users.append(user)
    return users


def _lock_users(db: Session, user_ids: Iterable[uuid.UUID]) -> None:
    for uid in sorted({str(u) for u in user_ids}):
        db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"cal:{uid}", 0))))


def _conflicts(
    db: Session,
    user_ids: list[uuid.UUID],
    starts_at: datetime,
    ends_at: datetime,
    exclude: uuid.UUID | None,
) -> list[uuid.UUID]:
    if not user_ids:
        return []
    stmt = (
        select(CalendarAttendee.user_id)
        .join(CalendarEvent, CalendarEvent.id == CalendarAttendee.event_id)
        .where(
            CalendarAttendee.user_id.in_(user_ids),
            CalendarEvent.status == CalendarEventStatus.SCHEDULED,
            CalendarEvent.kind.in_(list(MEETING_KINDS)),
            CalendarEvent.starts_at < ends_at,
            CalendarEvent.ends_at > starts_at,
        )
    )
    if exclude is not None:
        stmt = stmt.where(CalendarEvent.id != exclude)
    return sorted(set(db.scalars(stmt)), key=str)


def _ensure_free(
    db: Session,
    kind: CalendarEventKind,
    user_ids: list[uuid.UUID],
    starts_at: datetime,
    ends_at: datetime,
    exclude: uuid.UUID | None = None,
) -> None:
    if kind not in MEETING_KINDS:
        return
    _lock_users(db, user_ids)
    busy = _conflicts(db, user_ids, starts_at, ends_at, exclude)
    if busy:
        raise err("calendar.overlap", users=len(busy))


def attendee_ids(db: Session, event_id: uuid.UUID) -> list[uuid.UUID]:
    return list(
        db.scalars(select(CalendarAttendee.user_id).where(CalendarAttendee.event_id == event_id))
    )


def _notify(
    db: Session,
    audit: Audit,
    event: CalendarEvent,
    kind: NotificationKind,
    actor: uuid.UUID,
    op: str,
) -> None:
    users = [u for uid in attendee_ids(db, event.id) if (u := db.get(User, uid)) is not None]
    notifications.notify(
        db,
        users,
        kind,
        dedupe_key=f"{kind.value}:{event.id}:{op}",
        audit_id=audit.id,
        params={
            "reference": audit.reference,
            "title": event.title,
            "when": event.starts_at.astimezone(ZoneInfo(event.timezone)).strftime("%Y-%m-%d %H:%M"),
            "timezone": event.timezone,
        },
        link=f"/app/audits/{audit.id}/operations?tab=calendar",
        actor_id=actor,
    )


def create(
    db: Session,
    audit: Audit,
    actor: uuid.UUID,
    *,
    kind: CalendarEventKind,
    title: str,
    description: str | None,
    location: str | None,
    starts_at: datetime,
    ends_at: datetime | None,
    timezone: str,
    visibility: CalendarVisibility,
    remind_minutes: int | None,
    attendees: list[uuid.UUID],
    idempotency_key: str | None,
) -> tuple[CalendarEvent, bool]:
    """Returns ``(event, created)``; an idempotent replay returns the first event."""
    if idempotency_key:
        lock_idempotency(db, audit.id, actor, idempotency_key)
        existing = db.scalar(
            select(CalendarEvent).where(
                CalendarEvent.audit_id == audit.id,
                CalendarEvent.created_by_user_id == actor,
                CalendarEvent.idempotency_key == idempotency_key,
            )
        )
        if existing is not None:
            return existing, False
    validate_timezone(timezone)
    end = _check_period(kind, starts_at, ends_at)
    users = _attendees(db, audit, visibility, attendees)
    ids = [u.id for u in users]
    _ensure_free(db, kind, ids, starts_at, end)
    event = CalendarEvent(
        audit_id=audit.id,
        client_organization_id=audit.client_organization_id,
        kind=kind,
        title=title,
        description=description,
        location=location,
        starts_at=starts_at,
        ends_at=end,
        timezone=timezone,
        visibility=visibility,
        status=CalendarEventStatus.SCHEDULED,
        remind_minutes=remind_minutes,
        version=1,
        idempotency_key=idempotency_key,
        created_by_user_id=actor,
        updated_by_user_id=actor,
    )
    db.add(event)
    db.flush()
    for uid in ids:
        db.add(CalendarAttendee(event_id=event.id, user_id=uid))
    _history(
        db,
        event,
        "create",
        actor,
        "provider",
        to_status=event.status.value,
        details={
            "kind": kind.value,
            "starts_at": starts_at.isoformat(),
            "ends_at": end.isoformat(),
            "timezone": timezone,
            "visibility": visibility.value,
            "attendees": [str(u) for u in ids],
        },
    )
    db.flush()
    _notify(db, audit, event, NotificationKind.MEETING_SCHEDULED, actor, "create")
    return event, True


def update(
    db: Session,
    audit: Audit,
    event: CalendarEvent,
    actor: uuid.UUID,
    *,
    fields: dict[str, Any],
) -> CalendarEvent:
    """Edit and / or reschedule. Moving the time re-checks overlaps and re-notifies."""
    if event.status != CalendarEventStatus.SCHEDULED:
        raise err("calendar.cancelled")
    changes: dict[str, Any] = {}
    for name in ("title", "description", "location", "visibility", "remind_minutes"):
        if name in fields and getattr(event, name) != fields[name]:
            changes[name] = {"from": str(getattr(event, name)), "to": str(fields[name])}
            setattr(event, name, fields[name])
    if "timezone" in fields and fields["timezone"] != event.timezone:
        validate_timezone(fields["timezone"])
        changes["timezone"] = {"from": event.timezone, "to": fields["timezone"]}
        event.timezone = fields["timezone"]
    starts = fields.get("starts_at", event.starts_at)
    ends = fields.get("ends_at", event.ends_at if event.kind in MEETING_KINDS else None)
    if "starts_at" in fields or "ends_at" in fields:
        if "starts_at" in fields and event.kind in MEETING_KINDS and "ends_at" not in fields:
            ends = starts + (event.ends_at - event.starts_at)  # keep the duration
        end = _check_period(event.kind, starts, ends)
        if starts != event.starts_at or end != event.ends_at:
            changes["period"] = {
                "from": [event.starts_at.isoformat(), event.ends_at.isoformat()],
                "to": [starts.isoformat(), end.isoformat()],
            }
            event.starts_at = starts
            event.ends_at = end
            event.reminded_at = None  # a moved event is reminded again
    ids = attendee_ids(db, event.id)
    if "attendees" in fields:
        users = _attendees(db, audit, event.visibility, fields["attendees"])
        new_ids = [u.id for u in users]
        if set(new_ids) != set(ids):
            changes["attendees"] = {
                "from": sorted(str(u) for u in ids),
                "to": sorted(str(u) for u in new_ids),
            }
            for row in db.scalars(
                select(CalendarAttendee).where(CalendarAttendee.event_id == event.id)
            ):
                db.delete(row)
            db.flush()
            for uid in new_ids:
                db.add(CalendarAttendee(event_id=event.id, user_id=uid))
            ids = new_ids
    elif "visibility" in changes and event.visibility == CalendarVisibility.TEAM:
        # Client attendees cannot stay on a team-only event.
        _attendees(db, audit, event.visibility, ids)
    if not changes:
        return event
    _ensure_free(db, event.kind, ids, event.starts_at, event.ends_at, exclude=event.id)
    event.version += 1
    event.updated_by_user_id = actor
    action = "reschedule" if "period" in changes else "update"
    _history(db, event, action, actor, "provider", details=changes)
    db.flush()
    if action == "reschedule" or "attendees" in changes:
        _notify(
            db,
            audit,
            event,
            NotificationKind.MEETING_SCHEDULED,
            actor,
            f"v{event.version}",
        )
    return event


def hand_over(
    db: Session,
    audit: Audit,
    event: CalendarEvent,
    place: CalendarAttendee,
    to: uuid.UUID | None,
    actor: uuid.UUID,
) -> bool:
    """The person left (Sprint 19): a colleague takes the place if invited nowhere else at
    that time and allowed to be there; otherwise the meeting goes on without."""
    before = attendee_ids(db, event.id)
    db.delete(place)
    db.flush()
    after = [u for u in before if u != place.user_id]
    given = False
    if to is not None and to not in after:
        try:
            _attendees(db, audit, event.visibility, [to])
            _ensure_free(db, event.kind, [to], event.starts_at, event.ends_at, exclude=event.id)
        except AppError:
            pass
        else:
            db.add(CalendarAttendee(event_id=event.id, user_id=to))
            after.append(to)
            given = True
    event.version += 1
    event.updated_by_user_id = actor
    firm = db.scalar(
        select(Membership.id).where(
            Membership.organization_id == audit.provider_organization_id,
            Membership.user_id == place.user_id,
        )
    )
    changes = {
        "attendees": {
            "from": sorted(str(u) for u in before),
            "to": sorted(str(u) for u in after),
        }
    }
    _history(db, event, "handover", actor, "provider" if firm else "client", details=changes)
    db.flush()
    return given


def cancel(
    db: Session, audit: Audit, event: CalendarEvent, actor: uuid.UUID, reason: str
) -> CalendarEvent:
    if event.status == CalendarEventStatus.CANCELLED:
        return event  # idempotent
    if not reason.strip():
        raise err("calendar.reason_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    event.status = CalendarEventStatus.CANCELLED
    event.cancel_reason = reason.strip()
    event.version += 1
    event.updated_by_user_id = actor
    _history(
        db,
        event,
        "cancel",
        actor,
        "provider",
        note=reason.strip(),
        from_status=CalendarEventStatus.SCHEDULED.value,
        to_status=CalendarEventStatus.CANCELLED.value,
    )
    db.flush()
    _notify(db, audit, event, NotificationKind.MEETING_CANCELLED, actor, "cancel")
    return event


def history(db: Session, event_id: uuid.UUID) -> list[CalendarEventHistory]:
    return list(
        db.scalars(
            select(CalendarEventHistory)
            .where(CalendarEventHistory.event_id == event_id)
            .order_by(CalendarEventHistory.created_at, CalendarEventHistory.id)
        )
    )
