"""CYBERAUDIT PRO API entrypoint."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.router import api_router
from app.core.config import get_settings
from app.core.errors import install_error_handlers
from app.core.logs import configure_logging
from app.core.middleware import RequestContextMiddleware


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
    if get_settings().enforce_db_privilege_check:
        # Sprint 06.1 (R27): never serve with a database role that could alter the
        # integrity mechanisms (owner, superuser, DDL, TRUNCATE, history changes).
        from app.db.session import assert_runtime_privileges

        assert_runtime_privileges("api")
    if get_settings().platform_admin_key_required:
        from app.db.session import get_sessionmaker
        from app.services.user_keys import assert_administrators_can_enter

        with get_sessionmaker()() as db:
            assert_administrators_can_enter(db)
    # Sprint 23: never without a key that stored files need.
    from app.services.stored_files.keys import check_at_start

    check_at_start("api")
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging("api")
    docs = settings.is_dev_like or settings.environment == "staging"
    app = FastAPI(
        title=f"{settings.app_name} API",
        version="0.1.0",
        openapi_url=f"{settings.api_prefix}/openapi.json" if docs else None,
        docs_url=f"{settings.api_prefix}/docs" if docs else None,
        redoc_url=None,
        lifespan=_lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Content-Type", "X-CSRF-Token", "Accept-Language", "X-Request-ID"],
    )
    app.add_middleware(RequestContextMiddleware)
    install_error_handlers(app)
    app.include_router(api_router, prefix=settings.api_prefix)
    return app


app = create_app()
