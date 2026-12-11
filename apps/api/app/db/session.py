"""Database engine and session factory."""

from __future__ import annotations

from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings


@lru_cache
def get_engine() -> Engine:
    return create_engine(get_settings().database_url, pool_pre_ping=True, future=True)


@lru_cache
def get_sessionmaker() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), expire_on_commit=False, autoflush=False)


def get_db() -> Iterator[Session]:
    db = get_sessionmaker()()
    try:
        yield db
    finally:
        db.close()


def assert_runtime_privileges(component: str) -> None:
    """Refuse to start when the connected role exceeds the runtime privileges (R27)."""
    import logging

    from app.db.roles import privilege_problems

    with get_engine().connect() as conn:
        problems = privilege_problems(conn)
    if problems:
        logging.getLogger("cyberaudit.db").error(
            "database role check failed component=%s problems=%s", component, problems
        )
        raise RuntimeError(f"{component}: database role has excessive privileges: {problems}")
