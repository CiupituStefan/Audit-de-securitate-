"""E2E helper (Sprint 13): marks a pending domain challenge as verified.

    uv run python tests/e2e_prove_domain.py <organisation id> <domain>

The browser tests have no DNS zone of their own; the lookup itself is covered by the API
tests. It touches the end-to-end database only and refuses any other one.
"""

from __future__ import annotations

import sys
import uuid
from datetime import timedelta

from sqlalchemy import update

from app.core.audit_domain import DomainVerificationStatus
from app.core.config import get_settings
from app.db.base import utcnow
from app.db.session import get_sessionmaker
from app.models import DomainVerification


def main(organization_id: uuid.UUID, domain: str) -> None:
    name = get_settings().database_url.rsplit("/", 1)[-1]
    if "e2e" not in name or get_settings().environment != "test":
        raise SystemExit("refused: not the end-to-end test database")
    now = utcnow()
    with get_sessionmaker()() as db:
        done = db.scalars(
            update(DomainVerification)
            .where(
                DomainVerification.organization_id == organization_id,
                DomainVerification.domain == domain,
                DomainVerification.status == DomainVerificationStatus.PENDING,
            )
            .values(
                status=DomainVerificationStatus.VERIFIED,
                verified_at=now,
                valid_until=now + timedelta(days=90),
            )
            .returning(DomainVerification.id)
        ).all()
        db.commit()
    if len(done) != 1:
        raise SystemExit(f"expected one pending challenge, found {len(done)}")


if __name__ == "__main__":
    main(uuid.UUID(sys.argv[1]), sys.argv[2])
