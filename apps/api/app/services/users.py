from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.rbac import PRIVILEGED_ROLES
from app.models import Membership, User


def normalize_email(email: str) -> str:
    return email.strip().lower()


def get_user_by_email(db: Session, email: str) -> User | None:
    return db.scalar(
        select(User)
        .where(User.email == normalize_email(email))
        .options(selectinload(User.memberships).selectinload(Membership.organization))
    )


def requires_mfa(user: User) -> bool:
    """MFA is mandatory for platform admins and privileged roles; optional otherwise
    but enforced once a user has enabled it."""
    if user.mfa_enabled or user.is_platform_admin:
        return True
    return any(m.role in PRIVILEGED_ROLES for m in user.memberships)
