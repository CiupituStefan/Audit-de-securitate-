"""Marking vulnerabilities that a person must look at again.

Only in audits still running: after an audit ends nobody can take a decision there
(Sprint 16). The history of the match keeps every change either way, and what the client
must still fix is followed in its own list (``app/services/fixes``).
"""

from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit_domain import TERMINAL_STATUSES
from app.models import Audit, VulnerabilityMatch


def needs_review(db: Session, matches: Iterable[VulnerabilityMatch], reason: str) -> None:
    rows = list(matches)
    running = set(
        db.scalars(
            select(Audit.id).where(
                Audit.id.in_({m.audit_id for m in rows}),
                Audit.status.not_in(list(TERMINAL_STATUSES)),
            )
        )
    )
    for m in rows:
        if m.audit_id in running:
            m.needs_review = True
            m.needs_review_reason = reason
