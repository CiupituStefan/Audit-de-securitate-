"""How many rows a page's list shows at most (Sprint 18).

A page never loads more than its ceiling. A client's data export reads the same routes
and must not lose rows to a ceiling meant for a screen, so :func:`all_rows` lifts them
for the code that runs inside it. Nothing a request carries can do that.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

_all_rows: ContextVar[bool] = ContextVar("listing_all_rows", default=False)


def cap(rows: int) -> int | None:
    """The ceiling for ``select().limit()``; ``None`` (no limit) inside :func:`all_rows`."""
    return None if reading_all() else rows


def reading_all() -> bool:
    return _all_rows.get()


@contextmanager
def all_rows() -> Iterator[None]:
    token = _all_rows.set(True)
    try:
        yield
    finally:
        _all_rows.reset(token)
