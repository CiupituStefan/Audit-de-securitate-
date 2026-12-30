from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models import Membership, User


def normalize_email(email: str) -> str:
    return email.strip().lower()


def get_user_by_email(db: Session, email: str) -> User | None:
    return db.scalar(
        select(User)
        .where(User.email == normalize_email(email))
        .options(selectinload(User.memberships).selectinload(Membership.organization))
    )


def lock_user(db: Session, user_id: uuid.UUID) -> User:
    """The account as it is now, kept so until the transaction ends. Only against other
    changes: rows that point to it can still be written."""
    return db.scalars(
        select(User)
        .where(User.id == user_id)
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    ).one()


def requires_mfa(user: User) -> bool:
    """MFA is mandatory for every interactive account (Sprint 06.4, R34): platform
    administrators, provider staff and client users alike. A user without an enrolled
    authenticator can only enrol one (``mfa_enrollment_required``); there is no
    exemption, setting or role that skips it."""
    del user
    return True
