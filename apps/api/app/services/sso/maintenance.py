"""Daily: reminders before a domain proof or a client secret expires; old attempts."""

from __future__ import annotations

from datetime import date, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.audit_domain import NotificationKind
from app.core.sso import REMINDER_DAYS, ConnectionStatus
from app.db.base import utcnow
from app.models import SsoAttempt, SsoConnection
from app.services import notifications
from app.services.sso.common import link, managers, proofs, proven_until


def _step(when: date | None, today: date) -> str | None:
    """Which reminder is due: one per threshold and date, one more once it has passed."""
    days = (when - today).days if when is not None else 0
    if days <= 0:
        return "expired"
    due = [d for d in REMINDER_DAYS if days <= d]
    return str(min(due)) if due else None


def remind(db: Session, today: date | None = None) -> int:
    today = today or date.today()
    created = 0
    for row in db.scalars(
        select(SsoConnection).where(SsoConnection.status == ConnectionStatus.ACTIVE)
    ):
        zones = proofs(db, row.organization_id)
        dates: list[tuple[str, date | None]] = []
        for d in row.domains:
            until = proven_until(d, zones)
            dates.append((d, until.date() if until else None))
        if row.secret_expires_on is not None:
            dates.append(("client secret", row.secret_expires_on))
        for subject, when in dates:
            step = _step(when, today)
            if step is None:
                continue
            created += notifications.notify(
                db,
                managers(db, row.organization_id),
                NotificationKind.SSO_EXPIRING,
                dedupe_key=f"sso_expiring:{row.id}:{subject}:{when}:{step}"[:200],
                params={"name": row.display_name, "subject": subject, "date": when or today},
                organization_id=row.organization_id,
                link=link(row.organization_id),
            )
    db.commit()
    return created


def purge_attempts(db: Session) -> int:
    result = db.execute(
        delete(SsoAttempt).where(SsoAttempt.expires_at < utcnow() - timedelta(days=1))
    )
    db.commit()
    return int(getattr(result, "rowcount", 0) or 0)
