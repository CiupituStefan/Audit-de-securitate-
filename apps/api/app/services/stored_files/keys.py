"""Which keys the stored files need (Sprint 23). The application remembers the name of each
key it was started with, until ``storage-status`` or ``storage-reencrypt`` finds that no file
needs it. Without that, a key taken out too early would be noticed only when somebody
opens an old file."""

from __future__ import annotations

import logging
from collections.abc import Collection

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.base import utcnow
from app.models.stored_file import StorageKey
from app.services.storage import Keyring, StorageError

logger = logging.getLogger("cyberaudit.storage")

_TEXT = b"cyberaudit storage key"


def _place(name: str) -> bytes:
    return f"storage-key/{name}".encode()  # no stored file has such a key


def _sample(keyring: Keyring, name: str) -> bytes:
    return Keyring(name, {name: keyring.keys[name]}).encrypt(_TEXT, _place(name))


def _same(keyring: Keyring, row: StorageKey) -> bool:
    try:
        return keyring.decrypt(row.sample, _place(row.name)) == _TEXT
    except StorageError:
        return False


def known(db: Session) -> dict[str, StorageKey]:
    return {k.name: k for k in db.scalars(select(StorageKey).order_by(StorageKey.first_seen_at))}


def problems(db: Session, keyring: Keyring) -> list[str]:
    """Names only, never a key."""
    out = []
    for name, row in known(db).items():
        if name in keyring.keys:
            if not _same(keyring, row):
                out.append(
                    f"the key given as {name} is not the one the files were stored with under "
                    "that name; a new key needs a new name"
                )
        elif row.retired_at is None:
            out.append(f"stored files may need the key {name}, which is not configured")
    return out


def register(db: Session, keyring: Keyring) -> None:
    for name in keyring.keys:
        db.execute(
            insert(StorageKey)
            .values(name=name, sample=_sample(keyring, name))
            .on_conflict_do_nothing()
        )
    # New files use it, whatever was found before.
    in_use(db, keyring.active_id)
    db.commit()


def in_use(db: Session, name: str) -> None:
    db.execute(
        update(StorageKey)
        .where(StorageKey.name == name, StorageKey.retired_at.is_not(None))
        .values(retired_at=None)
    )


def settle(
    db: Session, keyring: Keyring, *, needed: Collection[str], wrong: Collection[str]
) -> None:
    """After every file was looked at: ``needed`` are the names some file still has, and
    ``wrong`` those under which some file did not open."""
    now = utcnow()
    for name, row in known(db).items():
        if name in needed or name == keyring.active_id:
            row.retired_at = None
        elif row.retired_at is None:
            row.retired_at = now
        # Recorded with a key that was put right since: the files say which one is right.
        if name in keyring.keys and name not in wrong and not _same(keyring, row):
            row.sample = _sample(keyring, name)
    db.flush()


def check_at_start(component: str) -> None:
    """Staging and production do not start without a key that stored files need (Q5)."""
    from app.db.session import get_sessionmaker

    try:
        keyring = Keyring.from_settings()
        with get_sessionmaker()() as db:
            found = problems(db, keyring)
            if not found:
                register(db, keyring)
    except (SQLAlchemyError, StorageError):
        if not get_settings().is_dev_like:
            raise
        logger.warning("%s: the keys of the stored files could not be checked", component)
        return
    if not found:
        return
    message = (
        f"{component}: {'; '.join(found)}. Put the missing keys back "
        "(CA_STORAGE_PREVIOUS_KEYS), or run storage-status: docs/OPERATIONS.md, section 43"
    )
    if get_settings().is_dev_like:
        logger.warning("%s", message)
        return
    logger.error("%s", message)
    raise RuntimeError(message)
