from __future__ import annotations

import logging

from app.db.base import utcnow
from app.emails.render import render_email
from app.models import User

logger = logging.getLogger("cyberaudit.notifications")


def notify_mfa_enabled(user: User) -> None:
    email = render_email("mfa_enabled", user.locale, user.full_name, when=utcnow())
    try:
        from app.worker import send_email

        send_email.delay(user.email, email.subject, email.body)
    except Exception:  # broker unavailable must not break the security flow
        logger.exception("Could not enqueue MFA notification for user %s", user.id)
