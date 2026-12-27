"""Replacing ``CA_ENCRYPTION_KEY`` (Sprint 15): what still needs an earlier key, and moving
it to the current one. Run from the command line only (docs/OPERATIONS.md §35).

* Batches, one transaction each: it can be stopped at any point and started again.
* A value is replaced only if it is still the one that was read (compare and swap), so an
  authenticator enrolled meanwhile is never overwritten.
* It runs as the owner of the tables. The secret of an approved SSO connection is frozen
  for everyone else, the API included (trigger ``sso_guard``, migration 0020).
* Results are counts. No value, key or fingerprint is printed or logged.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

import sqlalchemy as sa
from sqlalchemy import Connection, Engine, text
from sqlalchemy.orm import Session

from app.core import crypto
from app.core.config import get_settings
from app.db.roles import ident, roles_from_settings
from app.services.audit import record_event

# Every encrypted column. tests/test_encryption_rotation.py compares it with the schema.
TARGETS: tuple[tuple[str, str], ...] = (
    ("users", "mfa_secret_encrypted"),
    ("users", "mfa_pending_secret_encrypted"),
    ("sso_connections", "client_secret_encrypted"),
    ("sso_attempts", "verifier_encrypted"),
)
BATCH = 200
SWITCH = "cyberaudit.reencrypt"


@dataclass
class Tally:
    current: int = 0  # already readable with the current key
    earlier: int = 0  # needs an earlier key
    unreadable: int = 0  # no configured key opens it
    replaced: int = 0  # moved to the current key by this run
    changed_meanwhile: int = 0  # replaced by the application while we were reading

    def add(self, other: Tally) -> None:
        for name in self.__dataclass_fields__:
            setattr(self, name, getattr(self, name) + getattr(other, name))


def _as_owner(conn: Connection) -> None:
    roles = roles_from_settings(get_settings())
    if roles is not None:
        conn.execute(text(f"SET LOCAL ROLE {ident(roles.owner)}"))


def _batch(
    conn: Connection, table: str, column: str, after: uuid.UUID | None, limit: int, replace: bool
) -> tuple[Tally, uuid.UUID | None]:
    # Plain table objects: the models would also touch ``updated_at``.
    t = sa.table(table, sa.column("id", sa.Uuid()), sa.column(column))
    value = t.c[column]
    stmt = sa.select(t.c.id, value).where(value.is_not(None)).order_by(t.c.id).limit(limit)
    rows = conn.execute(stmt if after is None else stmt.where(t.c.id > after)).all()
    tally = Tally()
    for row_id, token in rows:
        if crypto.is_current(token):
            tally.current += 1
            continue
        try:
            fresh = crypto.refresh(token)
        except ValueError:
            tally.unreadable += 1
            continue
        if not replace:
            tally.earlier += 1
            continue
        done = conn.execute(
            sa.update(t).where(t.c.id == row_id, value == token).values({column: fresh})
        ).rowcount
        if done:
            tally.replaced += 1
        else:
            tally.changed_meanwhile += 1
    return tally, rows[-1][0] if len(rows) == limit else None


def _run(engine: Engine, *, replace: bool, batch: int) -> dict[str, Tally]:
    out: dict[str, Tally] = {}
    for table, column in TARGETS:
        total = out[f"{table}.{column}"] = Tally()
        after: uuid.UUID | None = None
        while True:
            with engine.begin() as conn:
                _as_owner(conn)
                if replace:
                    conn.execute(text(f"SET LOCAL {SWITCH} = 'on'"))
                tally, after = _batch(conn, table, column, after, batch, replace)
            total.add(tally)
            if after is None:
                break
    return out


def status(engine: Engine, *, batch: int = BATCH) -> dict[str, Tally]:
    """Reads only."""
    return _run(engine, replace=False, batch=batch)


def reencrypt(engine: Engine, *, batch: int = BATCH) -> dict[str, Tally]:
    """Move every value to the current key; what no key opens is left as it is."""
    out = _run(engine, replace=True, batch=batch)
    with engine.begin() as conn:
        _as_owner(conn)
        with Session(bind=conn) as db:
            record_event(
                db,
                action="encryption.reencrypted",
                outcome="success" if finished(out) else "failure",
                details={
                    name: {"replaced": t.replaced, "unreadable": t.unreadable}
                    for name, t in out.items()
                },
            )
            db.commit()  # of the session; the transaction ends with the block above
    return out


def finished(result: dict[str, Tally]) -> bool:
    """Whether the earlier keys can be removed, as far as this pass saw."""
    return not any(t.earlier or t.unreadable or t.changed_meanwhile for t in result.values())
