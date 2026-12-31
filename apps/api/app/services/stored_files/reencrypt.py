"""A new key for the stored files (Sprint 23): what each file needs, and moving all of them to
the current key. From the command line only (docs/OPERATIONS.md, section 43).

* One file at a time, under the lock of its record: nobody moves or disposes of it meanwhile.
  It can be stopped at any moment and started again.
* What was there is removed only after the new object was read back and is the same content.
* A file that is damaged, missing or refused is left exactly as it is, and counted.
* Results are counts and names of keys. No key, content or file name is printed or logged.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.base import utcnow
from app.db.roles import ident, roles_from_settings
from app.models import StoredFileCheck
from app.services.audit import record_event
from app.services.storage import (
    DocumentStore,
    Keyring,
    OlderVersion,
    StorageIntegrityError,
    StorageMissingError,
    StorageRefusedError,
    UnknownKeyError,
)
from app.services.stored_files import checks, keys
from app.services.stored_files.sources import SOURCES, StoredFile, again, files

UNREADABLE = "?"  # an object without the name of a key


class NotStartedError(Exception):
    """The application was not started with the current key yet."""


@dataclass
class Older:
    """Versions of before, still in the bucket: readable by whoever has the key and the
    bucket, until they go."""

    by_key: Counter[str] = field(default_factory=Counter)
    locked_until: datetime | None = None  # the last of them
    held: int = 0

    def add(self, version: OlderVersion, name: str | None) -> None:
        self.by_key[name or UNREADABLE] += 1
        self.held += version.held
        if version.locked_until and (
            self.locked_until is None or version.locked_until > self.locked_until
        ):
            self.locked_until = version.locked_until


@dataclass
class Report:
    files: int = 0
    by_key: Counter[str] = field(default_factory=Counter)  # as they are now
    moved: int = 0
    gone: int = 0  # moved or disposed of by the application meanwhile
    problems: dict[str, list[StoredFile]] = field(default_factory=dict)
    # Names under which a file did not open: damaged, or not that key.
    wrong: set[str] = field(default_factory=set)
    damaged_under: Counter[str] = field(default_factory=Counter)
    older: Older = field(default_factory=Older)
    # What the regular check, which reads whole files, found last: when, result, kind, place.
    last_check: list[tuple[datetime, str, str, str]] = field(default_factory=list)

    def problem(self, kind: str, file: StoredFile) -> None:
        self.problems.setdefault(kind, []).append(file)

    def earlier(self, active: str) -> Counter[str]:
        return Counter({k: n for k, n in self.by_key.items() if k not in (active, UNREADABLE)})

    def finished(self, active: str) -> bool:
        """Whether no file needs an earlier key, as far as this pass saw."""
        return not self.earlier(active) and not self.problems.get("refused")


@contextmanager
def _owner_session(engine: Engine) -> Iterator[Session]:
    """A connection of its own, as the owner of the tables: the migrator has no rights on
    them by itself."""
    roles = roles_from_settings(get_settings())
    with engine.connect() as conn:
        conn.detach()  # closed afterwards: nobody else gets one with this role
        if roles is not None:
            conn.execute(text(f"SET ROLE {ident(roles.owner)}"))
            conn.commit()
        with Session(bind=conn) as db:
            yield db


def _every_file(db: Session) -> Iterator[StoredFile]:
    for source in SOURCES:
        yield from files(db, source)


def _head(store: DocumentStore, file: StoredFile, out: Report) -> tuple[str | None, bool] | None:
    """The name of the key and whether it opens the file; ``None`` when there is nothing to
    read."""
    try:
        head = store.backend.head(file.storage_key)
    except StorageMissingError:
        out.problem("missing", file)
        return None
    except StorageRefusedError:
        out.problem("refused", file)
        return None
    name = Keyring.name_in(head)
    return name, store.keyring.opens(head, file.storage_key.encode())


def _does_not_open(file: StoredFile, name: str | None, store: DocumentStore, out: Report) -> None:
    out.by_key[name or UNREADABLE] += 1
    if name is not None and name not in store.keyring.keys:
        out.problem("no_key", file)
        return
    out.problem("damaged", file)
    if name is not None:
        out.wrong.add(name)
        out.damaged_under[name] += 1


def status(engine: Engine, store: DocumentStore) -> Report:
    """Reads the beginning of every file: enough to know the key and to try it. It says
    nothing about the content; the regular check does. Changes no file."""
    out = Report()
    with _owner_session(engine) as db:
        for file in _every_file(db):
            out.files += 1
            seen = _head(store, file, out)
            if seen is None:
                continue
            name, opens = seen
            if opens and name:
                out.by_key[name] += 1
            else:
                _does_not_open(file, name, store, out)
        for version in store.backend.older_versions():
            name = Keyring.name_in(store.backend.head_of(version))
            out.older.add(store.backend.with_lock(version), name)
        if not out.problems.get("refused"):
            keys.settle(db, store.keyring, needed=set(out.by_key), wrong=out.wrong)
        out.last_check = [
            (c.checked_at, c.result, c.source, c.storage_key)
            for c in db.scalars(
                select(StoredFileCheck)
                .where(StoredFileCheck.result != "ok")
                .order_by(StoredFileCheck.source, StoredFileCheck.storage_key)
            )
        ]
        db.commit()
    return out


def _move(db: Session, store: DocumentStore, file: StoredFile, out: Report) -> None:
    current = again(db, file, lock=True)
    if current is None:
        out.gone += 1
        return
    out.files += 1
    seen = _head(store, current, out)
    if seen is None:
        return
    name, opens = seen
    if not opens or name is None:
        _does_not_open(current, name, store, out)
        return
    active = store.keyring.active_id
    key, tenant = current.storage_key, current.tenant
    done = name == active
    if done and next(iter(store.backend.older_versions(key)), None) is None:
        out.by_key[active] += 1
        return
    try:
        if done:  # an interrupted run left the version of before
            store.get(tenant, key, sha256=current.sha256)
        else:
            store.reencrypt(tenant, key, sha256=current.sha256)
    except (StorageMissingError, StorageRefusedError, UnknownKeyError):
        raise  # it was there a moment ago: something is wrong with the store
    except StorageIntegrityError:
        out.by_key[name] += 1
        out.damaged_under[name] += 1
        out.problem("damaged", current)
        return
    out.by_key[active] += 1
    out.moved += not done
    for version in store.backend.remove_older(key):
        out.older.add(version, Keyring.name_in(store.backend.head_of(version)))
    checks.record(db, current, checks.Look("ok", active), utcnow())


def reencrypt(
    engine: Engine,
    store: DocumentStore,
    *,
    leave_damaged: bool = False,
    progress: Callable[[int], None] = lambda _: None,
) -> Report:
    """Everything to the current key. With ``leave_damaged``, a key that only damaged files
    still have counts as not needed: no key opens those any more."""
    out = Report()
    active = store.keyring.active_id
    with _owner_session(engine) as listing, _owner_session(engine) as db:
        if active not in keys.known(db):
            raise NotStartedError
        for n, file in enumerate(_every_file(listing), 1):
            listing.rollback()
            _move(db, store, file, out)
            db.commit()
            progress(n)
        needed = {
            name
            for name, count in out.by_key.items()
            if not leave_damaged or count > out.damaged_under[name]
        }
        if not out.problems.get("refused"):
            keys.settle(db, store.keyring, needed=needed, wrong=out.wrong)
        record_event(
            db,
            action="storage.reencrypted",
            outcome="success" if out.finished(active) and not out.problems else "failure",
            details={
                "key": active,
                "moved": out.moved,
                "older_versions": out.older.by_key.total(),
                **{kind: len(found) for kind, found in sorted(out.problems.items())},
            },
        )
        db.commit()
    return out
