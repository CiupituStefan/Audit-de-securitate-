"""Recovery codes: a sign-in without the authenticator, each once (Sprint 21).

Only their sums are kept, so they are shown when they are made and never again."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core import mfa
from app.core.accounts import FEW_CODES
from app.core.audit_domain import NotificationKind
from app.core.security import hash_token
from app.db.base import utcnow
from app.models import MfaRecoveryCode, User
from app.services import notifications


def renew(db: Session, user_id: uuid.UUID) -> list[str]:
    """New codes; those of before stop working, used or not."""
    codes = mfa.generate_recovery_codes()
    db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user_id))
    db.add_all(
        MfaRecoveryCode(user_id=user_id, code_hash=hash_token(mfa.normalize_recovery_code(c)))
        for c in codes
    )
    return codes


def consume(db: Session, user_id: uuid.UUID, code: str) -> bool:
    """Locked: of two sign-ins with one code at the same moment, one is refused."""
    record = db.scalar(
        select(MfaRecoveryCode)
        .where(
            MfaRecoveryCode.user_id == user_id,
            MfaRecoveryCode.code_hash == hash_token(mfa.normalize_recovery_code(code)),
            MfaRecoveryCode.used_at.is_(None),
        )
        .with_for_update()
    )
    if record is None:
        return False
    record.used_at = utcnow()
    db.flush()
    return True


def left(db: Session, user_id: uuid.UUID) -> tuple[int, datetime | None]:
    """How many still work, and when they were made."""
    unused = func.count().filter(MfaRecoveryCode.used_at.is_(None))
    row = db.execute(
        select(unused, func.max(MfaRecoveryCode.created_at)).where(
            MfaRecoveryCode.user_id == user_id
        )
    ).one()
    return row[0], row[1]


def warn_if_few(db: Session, user: User) -> int:
    """After one was used. Returns how many are left."""
    count, made = left(db, user.id)
    if count <= FEW_CODES and made is not None:
        notifications.notify(
            db,
            [user],
            NotificationKind.RECOVERY_CODES_LOW,
            dedupe_key=f"recovery_codes:{user.id}:{made.isoformat()}:{count}",
            params={"count": count},
            link="/app/settings#recovery-codes",
            organization_id=None,
        )
    return count
