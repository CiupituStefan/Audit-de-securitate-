"""Notifications: in-app records, localised email, preferences, de-duplication.

``notify`` is called inside the business transaction. For each recipient it inserts
one row keyed by ``(user_id, dedupe_key)`` with ``ON CONFLICT DO NOTHING``; the email is
queued only when the row was actually inserted, so retries and repeated clicks never
produce duplicate notifications or emails. The acting user is never notified about
their own action.

Only people who still have access are told (R105): ``notify`` checks it for every kind, so
a caller may pass whoever is recorded as assignee, owner or author.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.audit_domain import IN_APPLICATION_ONLY, NotificationKind, TeamRole
from app.core.config import get_settings
from app.core.i18n import normalize_locale, t
from app.core.rbac import Permission, has_permission
from app.db.base import utcnow
from app.emails.render import render_email
from app.models import (
    Audit,
    AuditTeamMember,
    Membership,
    Notification,
    NotificationPreference,
    Organization,
    User,
)

logger = logging.getLogger("cyberaudit.notifications")


def _enqueue_email(
    to: str,
    subject: str,
    body: str,
    template: str = "generic",
    notification_id: uuid.UUID | None = None,
) -> bool:
    try:
        from app.services.mailer import new_message_id
        from app.worker import send_email

        kwargs: dict[str, Any] = {"message_id": new_message_id(), "template": template}
        if notification_id is not None:
            kwargs["notification_id"] = str(notification_id)
        # The Message-ID is the idempotency key: fixed here, reused by every retry.
        send_email.delay(to, subject, body, **kwargs)
        return True
    except Exception:  # broker unavailable must not break the business flow
        logger.exception("Could not enqueue notification email")
        return False


def email_channel_available() -> bool:
    """Sprint 07: e-mail goes out only through the configured relay. Without one,
    notifications stay in-app and their e-mail status reads ``unavailable``."""
    return bool(get_settings().smtp_host)


def _email_budget_ok(user_id: uuid.UUID) -> bool:
    """Per-user e-mail budget for notifications (bursts become in-app only)."""
    from app.core.rate_limit import get_rate_limiter

    limit = get_settings().notification_email_per_hour
    return get_rate_limiter().hit(f"notif-email:{user_id}", limit, 3600)


def mark_email(
    db: Session, notification_id: uuid.UUID, state: str, error: str | None = None
) -> None:
    """Record the delivery outcome reported by the worker (no content, no address)."""
    from sqlalchemy import update

    db.execute(
        update(Notification)
        .where(Notification.id == notification_id)
        .values(
            email_status=state,
            email_error=error,
            email_attempts=Notification.email_attempts + 1,
            email_updated_at=utcnow(),
        )
    )


def notify_mfa_enabled(user: User) -> None:
    email = render_email("mfa_enabled", user.locale, user.full_name, when=utcnow())
    _enqueue_email(user.email, email.subject, email.body, template="mfa_enabled")


def notify_mfa_changed(user: User, template: str) -> None:
    """Sprint 06.3: ``mfa_replaced`` (new authenticator) or ``mfa_reset`` (by an
    administrator). Security notices: always sent, whatever the preferences."""
    email = render_email(template, user.locale, user.full_name, when=utcnow())
    _enqueue_email(user.email, email.subject, email.body, template=template)


def notify_account(to: User | Mailbox, template: str, **context: Any) -> None:
    """Sprint 21: something about the person's own account changed (``password_changed``,
    ``password_reset_done``…). Always sent, whatever the preferences."""
    email = render_email(template, to.locale, to.full_name, when=utcnow(), **context)
    _enqueue_email(to.email, email.subject, email.body, template=template)


@dataclass(frozen=True)
class Mailbox:
    """Where to write to somebody whose account may no longer say it."""

    email: str
    full_name: str
    locale: str


def notify_removal(to: User | Mailbox, template: str, **context: Any) -> None:
    """Sprint 19: ``person_removal_requested``, ``_scheduled``, ``_stopped`` or ``_done``.
    Always sent, whatever the preferences: it is about the account itself."""
    email = render_email(template, to.locale, to.full_name, when=utcnow(), **context)
    _enqueue_email(to.email, email.subject, email.body, template=template)


def notify_account_locked(user: User, *, minutes: int) -> None:
    """Sprint 06.4 (R35): the account was locked after repeated wrong passwords or MFA
    codes. The login itself never says so (no enumeration): this e-mail does."""
    email = render_email(
        "account_locked", user.locale, user.full_name, when=utcnow(), minutes=minutes
    )
    _enqueue_email(user.email, email.subject, email.body, template="account_locked")


def notify_login_source_blocked(user: User, *, minutes: int) -> None:
    """Sprint 06.5 (R42): sign-in from one address was blocked; the account is not."""
    email = render_email(
        "login_source_blocked", user.locale, user.full_name, when=utcnow(), minutes=minutes
    )
    _enqueue_email(user.email, email.subject, email.body, template="login_source_blocked")


def notify_login_attack_detected(user: User, *, minutes: int) -> None:
    """Sprint 06.5 (R42): distributed guessing; only known sources are accepted."""
    email = render_email(
        "login_attack_detected", user.locale, user.full_name, when=utcnow(), minutes=minutes
    )
    _enqueue_email(user.email, email.subject, email.body, template="login_attack_detected")


def preferences_for(db: Session, user_id: uuid.UUID) -> dict[NotificationKind, tuple[bool, bool]]:
    rows = db.scalars(
        select(NotificationPreference).where(NotificationPreference.user_id == user_id)
    )
    prefs = {kind: (True, kind not in IN_APPLICATION_ONLY) for kind in NotificationKind}
    for row in rows:
        prefs[row.kind] = (row.in_app, row.email)
    return prefs


# Kinds with a sentence for each thing that may have happened.
WITH_CHANGE = (NotificationKind.PLATFORM_ADMIN_CHANGED, NotificationKind.STORED_FILES_PROBLEM)


def render_notification(kind: NotificationKind, locale: str, params: dict[str, Any]) -> str:
    lang = normalize_locale(locale) or "ro"
    if params.get("by") == "platform_admin":  # an organisation is not told which one
        params = {**params, "name": t("notification.by_platform_admin", lang)}
    if kind in WITH_CHANGE and "change" in params:
        return t(f"notification.{kind.value}.{params['change']}", lang, **params)
    return t(f"notification.{kind.value}", lang, **params)


def with_access(
    db: Session,
    user_ids: Iterable[uuid.UUID],
    *,
    audit_id: uuid.UUID | None,
    organization_id: uuid.UUID | None,
) -> set[uuid.UUID]:
    """Those who are still members of the organisation, or of one of the two of the audit.
    The organisation counts when both are given: an audit may only be the occasion."""
    if audit_id is None and organization_id is None:  # about the account itself
        return set(
            db.scalars(select(User.id).where(User.id.in_(list(user_ids)), User.is_active.is_(True)))
        )
    stmt = (
        select(Membership.user_id)
        .join(User, User.id == Membership.user_id)
        .join(Organization, Organization.id == Membership.organization_id)
        .where(
            Membership.user_id.in_(list(user_ids)),
            Membership.is_active.is_(True),
            User.is_active.is_(True),
            Organization.is_active.is_(True),
        )
    )
    if organization_id is not None:
        stmt = stmt.where(Membership.organization_id == organization_id)
    elif audit_id is not None:
        stmt = stmt.join(
            Audit,
            or_(
                Audit.provider_organization_id == Membership.organization_id,
                Audit.client_organization_id == Membership.organization_id,
            ),
        ).where(Audit.id == audit_id)
    return set(db.scalars(stmt))


def notify(
    db: Session,
    recipients: Iterable[User],
    kind: NotificationKind,
    *,
    dedupe_key: str,
    audit_id: uuid.UUID | None = None,
    organization_id: uuid.UUID | None = None,
    params: dict[str, Any] | None = None,
    link: str | None = None,
    actor_id: uuid.UUID | None = None,
) -> int:
    """Create notifications; returns how many were newly created."""
    recipients = list(recipients)
    able = (
        with_access(
            db, {u.id for u in recipients}, audit_id=audit_id, organization_id=organization_id
        )
        if recipients
        else set()
    )
    params = {k: str(v) for k, v in (params or {}).items()}
    seen: set[uuid.UUID] = set()
    created = 0
    for user in recipients:
        if user.id in seen or user.id == actor_id or user.id not in able:
            continue
        seen.add(user.id)
        in_app, email = preferences_for(db, user.id)[kind]
        new_id = db.scalar(
            insert(Notification)
            .values(
                id=uuid.uuid4(),
                user_id=user.id,
                kind=kind,
                audit_id=audit_id,
                organization_id=organization_id,
                params=params,
                link=link,
                dedupe_key=dedupe_key[:200],
                in_app=in_app,
                emailed=email,
            )
            .on_conflict_do_nothing(constraint="uq_notification_user_dedupe")
            .returning(Notification.id)
        )
        if new_id is None:
            continue  # same operation already notified
        created += 1
        state = "disabled"
        if email and not email_channel_available():
            state = "unavailable"
        elif email and not _email_budget_ok(user.id):
            state = "rate_limited"
        elif email:
            state = "queued"
        if state != "queued":
            _set_state(db, new_id, state)
            continue
        if email:
            loc = normalize_locale(user.locale) or "ro"
            body = "\n\n".join(
                [
                    t("email.greeting", loc, name=user.full_name),
                    render_notification(kind, loc, params),
                    f"{get_settings().app_base_url}/{loc}{link}" if link else "",
                    t("email.notification.footer", loc),
                ]
            ).strip()
            queued = _enqueue_email(
                user.email,
                t("email.notification.subject", loc),
                body + "\n",
                template=kind.value,
                notification_id=new_id,
            )
            _set_state(db, new_id, "queued" if queued else "failed", None if queued else "broker")
    return created


def _set_state(db: Session, nid: uuid.UUID, state: str, error: str | None = None) -> None:
    from sqlalchemy import update

    db.execute(
        update(Notification)
        .where(Notification.id == nid, Notification.email_status.is_(None))
        .values(email_status=state, email_error=error, email_updated_at=utcnow())
    )


# ---------------------------------------------------------------------------
# Recipient helpers
# ---------------------------------------------------------------------------


def org_users_with(db: Session, organization_id: uuid.UUID, permission: Permission) -> list[User]:
    rows = db.execute(
        select(User, Membership.role)
        .join(Membership, Membership.user_id == User.id)
        .where(
            Membership.organization_id == organization_id,
            Membership.is_active.is_(True),
            User.is_active.is_(True),
        )
    ).all()
    return [u for u, role in rows if has_permission(role, permission)]


def team_users(
    db: Session, audit_id: uuid.UUID, roles: Iterable[TeamRole] | None = None
) -> list[User]:
    # Only members still active in the provider organisation receive anything.
    stmt = (
        select(User)
        .join(AuditTeamMember, AuditTeamMember.user_id == User.id)
        .join(Audit, Audit.id == AuditTeamMember.audit_id)
        .join(
            Membership,
            (Membership.user_id == User.id)
            & (Membership.organization_id == Audit.provider_organization_id),
        )
        .where(
            AuditTeamMember.audit_id == audit_id,
            User.is_active.is_(True),
            Membership.is_active.is_(True),
        )
    )
    if roles is not None:
        stmt = stmt.where(AuditTeamMember.role.in_(list(roles)))
    return list(db.scalars(stmt))
