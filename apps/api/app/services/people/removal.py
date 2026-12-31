"""Removing a person from the platform (Sprint 19).

Asked by the person or by an administrator of an organisation of theirs, prepared by one
platform administrator, approved by another, and carried out after a waiting period by a
periodic job, in one transaction. What stands in the way is looked at each time, last with
the account locked: a removal never leaves a member, open work or a hold behind it.

What goes, what is replaced and what stays is in ``app/core/personal_data.py``. The row of
the account stays because histories point to it; it carries "Former user <code>" and can
never be used again. The name and the address are written nowhere else on the way.
"""

from __future__ import annotations

import logging
import re
import secrets
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import timedelta
from itertools import product
from typing import Any

from fastapi import status
from sqlalchemy import Text, cast, delete, func, literal, or_, select, update
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind
from app.core.config import get_settings
from app.core.errors import AppError, not_found
from app.core.personal_data import (
    OPEN_REMOVAL,
    REMOVAL_TRANSITIONS,
    Blocker,
    RemovalEventKind,
    RemovalStatus,
    removed_address,
    removed_name,
)
from app.core.retention import HoldStatus
from app.db.base import utcnow
from app.models import (
    Audit,
    AuditTeamMember,
    EmailChange,
    LegalHold,
    Membership,
    MfaRecoveryCode,
    Notification,
    NotificationPreference,
    Organization,
    PersonRemoval,
    PersonRemovalEvent,
    SsoAttempt,
    SsoIdentity,
    User,
    UserKey,
    UserSession,
    UserToken,
)
from app.services import notifications, platform_admins
from app.services.audit import record_event
from app.services.people import earlier_names, open_work

log = logging.getLogger(__name__)

LINK = "/app/admin/people"
_CODE = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # nothing that reads as something else


@dataclass(frozen=True)
class Standing:
    """One thing in the way, and where; the place is for platform administrators only."""

    blocker: Blocker
    organization: Organization | None = None
    count: int = 1


def standing(db: Session, user: User, *, only_org: uuid.UUID | None = None) -> list[Standing]:
    memberships = db.execute(
        select(Membership, Organization)
        .join(Organization, Organization.id == Membership.organization_id)
        .where(Membership.user_id == user.id)
        .order_by(Organization.name)
    ).all()
    out = []
    for membership, org in memberships:
        if only_org is not None and org.id != only_org:
            continue
        if membership.is_active:
            out.append(Standing(Blocker.MEMBERSHIP, org))
        work = sum(len(items) for items in open_work.of(db, org, user.id).values())
        if work:
            out.append(Standing(Blocker.OPEN_WORK, org, work))
    if only_org is not None:
        return out
    held = db.execute(
        select(Organization, func.count())
        .select_from(LegalHold)
        .join(Organization, Organization.id == LegalHold.client_organization_id)
        .where(LegalHold.status != HoldStatus.RELEASED, _takes_part(user.id))
        .group_by(Organization.id)
        .order_by(Organization.name)
    ).all()
    out += [Standing(Blocker.LEGAL_HOLD, org, n) for org, n in held]
    if user.is_platform_admin and user.is_active and not active_platform_admins(db, user.id):
        out.append(Standing(Blocker.PLATFORM_ADMIN))
    return out


def _takes_part(user_id: uuid.UUID) -> Any:
    """In an audit the hold covers: in its team, its lead, or a member of the client."""
    covered = (Audit.id == LegalHold.audit_id) | (
        LegalHold.audit_id.is_(None)
        & (Audit.client_organization_id == LegalHold.client_organization_id)
        & (Audit.provider_organization_id == LegalHold.organization_id)
    )
    in_team = (
        select(AuditTeamMember.id)
        .where(AuditTeamMember.audit_id == Audit.id, AuditTeamMember.user_id == user_id)
        .exists()
    )
    member = (
        select(Membership.id)
        .where(
            Membership.user_id == user_id,
            Membership.organization_id == LegalHold.client_organization_id,
        )
        .exists()
    )
    return or_(
        member,
        select(Audit.id).where(covered, or_(Audit.lead_auditor_id == user_id, in_team)).exists(),
    )


def active_platform_admins(db: Session, but: uuid.UUID) -> list[User]:
    return list(
        db.scalars(
            select(User).where(
                User.is_platform_admin.is_(True), User.is_active.is_(True), User.id != but
            )
        )
    )


def _refuse_if_standing(db: Session, user: User) -> None:
    found = standing(db, user)
    if found:
        raise AppError("removal.blocked", status.HTTP_409_CONFLICT)


def check_text(user: User, text: str | None) -> str | None:
    """A reason or a note stays for good: it may not name the person."""
    clean = " ".join((text or "").split())
    if not clean:
        return None
    words = set(re.findall(r"\w+", clean.casefold()))
    names = set(re.findall(r"\w+", user.full_name.casefold()))
    if (names and names <= words) or user.email.casefold() in clean.casefold():
        raise AppError("removal.names_person", status.HTTP_422_UNPROCESSABLE_CONTENT)
    return clean


# --- the steps -----------------------------------------------------------------------------


def _event(
    db: Session, row: PersonRemoval, kind: RemovalEventKind, actor: uuid.UUID | None, **details: Any
) -> None:
    db.add(
        PersonRemovalEvent(removal_id=row.id, kind=kind.value, actor_user_id=actor, details=details)
    )


def _tell_admins(
    db: Session, row: PersonRemoval, kind: NotificationKind, actor: uuid.UUID | None, key: str = ""
) -> None:
    notifications.notify(
        db,
        active_platform_admins(db, row.user_id),
        kind,
        dedupe_key=f"{kind.value}:{row.id}{key}",
        audit_id=None,
        organization_id=None,
        params={"code": row.code},
        link=LINK,
        actor_id=actor,
    )


def open_for(db: Session, user_id: uuid.UUID) -> PersonRemoval | None:
    return db.scalar(
        select(PersonRemoval).where(
            PersonRemoval.user_id == user_id, PersonRemoval.status.in_(OPEN_REMOVAL)
        )
    )


def request(
    db: Session,
    user: User,
    actor: User,
    reason: str,
    *,
    organization_id: uuid.UUID | None = None,
) -> PersonRemoval:
    if user.removed_at is not None:
        raise not_found()
    text = check_text(user, reason)
    if text is None:
        raise AppError("validation.field_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    row = PersonRemoval(
        id=uuid.uuid4(),
        user_id=user.id,
        code="".join(secrets.choice(_CODE) for _ in range(8)),
        status=RemovalStatus.REQUESTED.value,
        reason=text,
        requested_by_user_id=actor.id,
        organization_id=organization_id,
    )
    try:
        with db.begin_nested():
            db.add(row)
            db.flush()
    except IntegrityError:
        raise AppError("removal.already_open", status.HTTP_409_CONFLICT) from None
    _event(db, row, RemovalEventKind.REQUESTED, actor.id)
    _tell_admins(db, row, NotificationKind.PERSON_REMOVAL_REQUESTED, actor.id)
    return row


def load(db: Session, removal_id: uuid.UUID) -> tuple[PersonRemoval, User]:
    """Locked: two decisions wait for each other, and so do a decision and the job."""
    row = db.scalar(
        select(PersonRemoval)
        .where(PersonRemoval.id == removal_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None:
        raise not_found()
    user = db.get(User, row.user_id)
    assert user is not None
    return row, user


def _check(row: PersonRemoval, to: RemovalStatus) -> None:
    if to not in REMOVAL_TRANSITIONS[RemovalStatus(row.status)]:
        raise AppError("removal.state", status.HTTP_409_CONFLICT)


def _not_about_oneself(row: PersonRemoval, actor: User) -> None:
    if row.user_id == actor.id:
        raise AppError("removal.own", status.HTTP_403_FORBIDDEN)


def prepare(db: Session, row: PersonRemoval, user: User, actor: User) -> None:
    _not_about_oneself(row, actor)
    _check(row, RemovalStatus.PREPARED)
    _refuse_if_standing(db, user)
    row.status = RemovalStatus.PREPARED.value
    row.prepared_by_user_id = actor.id
    row.prepared_at = utcnow()
    _event(db, row, RemovalEventKind.PREPARED, actor.id)
    _tell_admins(db, row, NotificationKind.PERSON_REMOVAL_PREPARED, actor.id)


def approve(db: Session, row: PersonRemoval, user: User, actor: User) -> None:
    _not_about_oneself(row, actor)
    _check(row, RemovalStatus.SCHEDULED)
    if row.prepared_by_user_id == actor.id:
        raise AppError("removal.second_person", status.HTTP_403_FORBIDDEN)
    _refuse_if_standing(db, user)
    now = utcnow()
    row.status = RemovalStatus.SCHEDULED.value
    row.approved_by_user_id = actor.id
    row.approved_at = now
    row.execute_after = now + timedelta(days=get_settings().person_removal_wait_days)
    _event(
        db, row, RemovalEventKind.APPROVED, actor.id, execute_after=row.execute_after.isoformat()
    )


def refuse(db: Session, row: PersonRemoval, user: User, actor: User, note: str) -> None:
    _not_about_oneself(row, actor)
    _check(row, RemovalStatus.REFUSED)
    text = check_text(user, note)
    if text is None:
        raise AppError("validation.field_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    row.status = RemovalStatus.REFUSED.value
    row.decision_note = text
    row.ended_at = utcnow()
    row.ended_by_user_id = actor.id
    _event(db, row, RemovalEventKind.REFUSED, actor.id)


def cancel(db: Session, row: PersonRemoval, actor: User) -> None:
    _check(row, RemovalStatus.CANCELLED)
    row.status = RemovalStatus.CANCELLED.value
    row.ended_at = utcnow()
    row.ended_by_user_id = actor.id
    _event(db, row, RemovalEventKind.CANCELLED, actor.id)


# --- carrying it out -----------------------------------------------------------------------


def _count(result: Any) -> int:
    return int(getattr(result, "rowcount", 0) or 0)


def _in_notifications(db: Session, user: User, name: str) -> int:
    """Notifications of others that say who it was ("Ana Pop asked for a copy")."""
    orgs: Iterable[uuid.UUID] = db.scalars(
        select(Membership.organization_id).where(Membership.user_id == user.id)
    ).all()
    changed = 0
    # An earlier name counts only for the time the person had it: it may be a colleague's.
    names: list[tuple[str, list[Any]]] = [(user.full_name, [])]
    for e in earlier_names.of(db, user):
        if e.kind == "name":
            limits = [Notification.created_at <= e.until]
            if e.since is not None:
                limits.append(Notification.created_at >= e.since)
            names.append((e.value, limits))
    for key, (written, limits) in product(("person", "name", "from", "to"), names):
        changed += _count(
            db.execute(
                update(Notification)
                .where(
                    Notification.organization_id.in_(orgs),
                    Notification.params[key].astext == written,
                    *(limits if key in ("person", "name") else []),
                )
                .values(
                    params=func.jsonb_set(
                        Notification.params,
                        cast([key], ARRAY(Text)),
                        func.to_jsonb(cast(literal(name), Text)),
                    )
                )
                .execution_options(synchronize_session=False)
            )
        )
    return changed


def carry_out(db: Session, row: PersonRemoval, user: User) -> dict[str, int]:
    """With both rows locked and nothing in the way."""
    now = utcnow()
    done: dict[str, int] = {}
    name, address = removed_name(row.code), removed_address(row.code)
    own: dict[str, Any] = {
        "sessions": UserSession,
        "links": UserToken,
        "recovery_codes": MfaRecoveryCode,
        "keys": UserKey,
        "notifications": Notification,
        "preferences": NotificationPreference,
        "address_changes": EmailChange,
    }
    for key, model in own.items():
        done[key] = _count(db.execute(delete(model).where(model.user_id == user.id)))
    db.execute(
        delete(SsoAttempt).where(
            or_(
                SsoAttempt.user_id == user.id,
                SsoAttempt.link_email.in_(earlier_names.values(db, user)),
            )
        )
    )
    done["named_in_notifications"] = _in_notifications(db, user, name)
    platform_admins.person_removed(db, user)
    db.execute(
        update(SsoIdentity)
        .where(SsoIdentity.user_id == user.id, SsoIdentity.removed_at.is_(None))
        .values(removed_at=now)
    )
    done["sign_in"] = sum(1 for v in (user.password_hash, user.mfa_secret_encrypted) if v)
    user.email = address
    user.full_name = name
    user.password_hash = None
    user.mfa_enabled = False
    user.mfa_secret_encrypted = None
    user.mfa_pending_secret_encrypted = None
    user.mfa_last_used_step = None
    user.codes_off_at = None
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = None
    user.is_active = False
    user.is_platform_admin = False
    user.removed_at = now
    db.flush()
    # Only now: the database lets them be emptied for somebody who was removed.
    done["company_accounts"] = _count(
        db.execute(
            update(SsoIdentity).where(SsoIdentity.user_id == user.id).values(email="", subject="")
        )
    )
    row.status = RemovalStatus.DONE.value
    row.ended_at = now
    row.blocked = None
    row.result = done
    _event(db, row, RemovalEventKind.DONE, None, **done)
    record_event(
        db,
        action="person.removed",
        outcome="success",
        target_type="person_removal",
        target_id=row.id,
        details={"code": row.code, **done},
    )
    return done


def run_due(db: Session) -> dict[str, int]:
    """Hourly. Each removal in its own transaction: after a failure the others go on, and
    the next run takes up what is left."""
    counts = {"done": 0, "blocked": 0, "failed": 0}
    due = list(
        db.scalars(
            select(PersonRemoval.id)
            .where(
                PersonRemoval.status == RemovalStatus.SCHEDULED.value,
                PersonRemoval.execute_after <= func.now(),
            )
            .order_by(PersonRemoval.execute_after)
        )
    )
    db.commit()
    for removal_id in due:
        try:
            outcome = _take_up(db, removal_id)
        except Exception:
            # Everything about this person is as it was; the request says SCHEDULED.
            db.rollback()
            log.exception("removal %s failed", removal_id)
            outcome = "failed"
        if outcome:
            counts[outcome] += 1
    return counts


def _take_up(db: Session, removal_id: uuid.UUID) -> str | None:
    row = db.scalar(
        select(PersonRemoval)
        .where(
            PersonRemoval.id == removal_id,
            PersonRemoval.status == RemovalStatus.SCHEDULED.value,
        )
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    )
    if row is None:  # cancelled meanwhile, or another worker has it
        db.rollback()
        return None
    user = db.scalar(
        select(User)
        .where(User.id == row.user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    assert user is not None
    found = standing(db, user)
    if found:
        codes = sorted({s.blocker.value for s in found})
        if codes != row.blocked:
            row.blocked = codes
            _event(db, row, RemovalEventKind.BLOCKED, None, blocked=codes)
            _tell_admins(
                db,
                row,
                NotificationKind.PERSON_REMOVAL_BLOCKED,
                None,
                f":{utcnow().date().isoformat()}",
            )
        db.commit()
        return "blocked"
    was = notifications.Mailbox(user.email, user.full_name, user.locale)
    carry_out(db, row, user)
    db.commit()
    notifications.notify_removal(was, "person_removal_done")
    return "done"
