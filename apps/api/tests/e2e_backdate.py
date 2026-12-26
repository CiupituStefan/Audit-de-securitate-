"""E2E helper (Sprint 12): pretends that an audit closed years ago.

    uv run python tests/e2e_backdate.py <audit id> <years>

A retention period cannot be waited for in a browser test, so the closing date of one
closed audit is moved back and the promised minimum date of its working files is taken
off. It touches the end-to-end database only and refuses any other one.
"""

from __future__ import annotations

import sys
import uuid
from datetime import timedelta

from sqlalchemy import update

from app.core.config import get_settings
from app.db.base import utcnow
from app.db.session import get_sessionmaker
from app.models import Audit, OperationFile


def main(audit_id: uuid.UUID, years: int) -> None:
    name = get_settings().database_url.rsplit("/", 1)[-1]
    if "e2e" not in name or get_settings().environment != "test":
        raise SystemExit("refused: not the end-to-end test database")
    with get_sessionmaker()() as db:
        db.execute(
            update(Audit)
            .where(Audit.id == audit_id, Audit.status_changed_at.is_not(None))
            .values(status_changed_at=utcnow() - timedelta(days=366 * years))
        )
        db.execute(
            update(OperationFile)
            .where(OperationFile.audit_id == audit_id)
            .values(retain_until=None)
        )
        db.commit()


if __name__ == "__main__":
    main(uuid.UUID(sys.argv[1]), int(sys.argv[2]))
