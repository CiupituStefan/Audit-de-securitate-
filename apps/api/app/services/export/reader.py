"""Reading what a client sees, through the very routes that answer its pages.

There is no second set of visibility rules to keep in step: the export asks the same
functions as the browser, in this process and without a network, as the administrator
who requested it. Three safeguards:

* the reader is a member of **one** organisation, whatever else the person belongs to;
* the database transaction is read-only and shows one instant (``snapshot``), and a
  route that tries to commit fails: reading has no side effect;
* nothing is served: the application built here is never bound to a port.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from typing import Any, cast

import httpx
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import Auth, get_auth, get_auth_partial
from app.api.listing import all_rows
from app.core.errors import install_error_handlers
from app.core.i18n import Locale, set_locale
from app.db.session import get_db
from app.models import Membership, User, UserSession

PAGE_SIZE = 100
NOT_VISIBLE = (403, 404)


class ReadError(Exception):
    """A page answered with an error: the export fails, it does not skip it."""

    def __init__(self, path: str, status: int, code: str) -> None:
        super().__init__(f"{path}: {status} {code}")
        self.path = path
        self.status = status
        self.code = code


class SnapshotSession(Session):
    """One instant of the database. Reading must not end it or change anything."""

    def commit(self) -> None:
        raise RuntimeError("a page read for an export tried to write")


@contextmanager
def snapshot(inline: Session | None = None) -> Iterator[Session]:
    """A read-only session on one consistent picture of the database.

    ``inline`` (development and tests) reads inside the caller's transaction; the
    savepoint keeps it read-only only for as long as the reading lasts."""
    if inline is not None:
        inline.flush()
        connection = inline.connection()
        with connection.begin_nested() as nested:
            connection.execute(text("SET LOCAL transaction_read_only = on"))
            session = SnapshotSession(bind=connection, autoflush=False)
            try:
                yield session
            finally:
                session.close()
                nested.rollback()
        return
    from app.db.session import get_engine

    with get_engine().connect() as raw:
        connection = raw.execution_options(
            isolation_level="REPEATABLE READ", postgresql_readonly=True
        )
        with connection.begin():
            session = SnapshotSession(bind=connection, autoflush=False)
            try:
                yield session
            finally:
                session.close()


class _ClientAuth(Auth):
    """The requesting administrator, as a member of the exported organisation only."""

    def __init__(self, user: User, membership: Membership) -> None:
        super().__init__(session=cast(UserSession, None), user=user)
        self._membership = membership

    @property
    def memberships(self) -> list[Membership]:
        return [self._membership]

    @property
    def limited(self) -> bool:
        return True

    @property
    def mfa_satisfied(self) -> bool:
        return True


class Reader:
    def __init__(
        self, db: Session, user: User, membership: Membership, lang: Locale = "ro"
    ) -> None:
        from app.api.router import api_router

        self.db = db
        self.lang: Locale = lang
        # The person's other powers do not come along.
        user.is_platform_admin = False
        self.organization_id: uuid.UUID = membership.organization_id
        auth = _ClientAuth(user, membership)
        app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
        install_error_handlers(app)
        app.include_router(api_router)
        app.dependency_overrides = {
            get_db: lambda: db,
            get_auth_partial: lambda: auth,
            get_auth: lambda: auth,
        }
        self._client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://export.invalid"
        )
        self._runner = asyncio.Runner()

    def __enter__(self) -> Reader:
        return self

    def __exit__(self, *_: object) -> None:
        self._runner.run(self._client.aclose())
        self._runner.close()

    async def _request(self, path: str, params: dict[str, Any]) -> httpx.Response:
        set_locale(self.lang)
        with all_rows():
            return await self._client.get(path, params=params)

    def _answer(self, path: str, params: dict[str, Any]) -> httpx.Response | None:
        r = self._runner.run(self._request(path, params))
        if r.status_code in NOT_VISIBLE:
            return None
        if r.status_code != 200:
            code = "error"
            with suppress(ValueError, KeyError, TypeError):
                code = str(r.json()["error"]["code"])
            raise ReadError(path, r.status_code, code)
        return r

    def get(self, path: str, **params: Any) -> Any:
        """The page's answer, or ``None`` when this client is not shown the page."""
        r = self._answer(path, params)
        return None if r is None else r.json()

    def text(self, path: str, **params: Any) -> str:
        r = self._answer(path, params)
        if r is None:
            raise ReadError(path, 404, "not_found")
        return r.text

    def rows(self, path: str, **params: Any) -> list[Any]:
        """A plain list; empty when the page is not shown."""
        data = self.get(path, **params)
        return [] if data is None else list(data)

    def pages(self, path: str, **params: Any) -> list[Any]:
        """Every page of a paged list."""
        out: list[Any] = []
        page = 1
        while True:
            data = self.get(path, page=page, page_size=PAGE_SIZE, **params)
            if data is None:
                return out
            out.extend(data["items"])
            if not data["items"] or len(out) >= data["total"]:
                return out
            page += 1

    def events(self, path: str, **params: Any) -> list[Any]:
        """A history read backwards by ``before_id``."""
        out: list[Any] = []
        while True:
            more = {"before_id": out[-1]["id"]} if out else {}
            data = self.get(path, limit=PAGE_SIZE, **params, **more)
            if not data:
                return out
            out.extend(data)
