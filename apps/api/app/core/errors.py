"""Uniform, localised error responses.

Every error body has the shape::

    {"error": {"code": "<i18n key>", "message": "<localised>", "fields": [...]}}
"""

from __future__ import annotations

import logging
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError
from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import OperationalError, ProgrammingError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.i18n import t

logger = logging.getLogger("cyberaudit.errors")

# The words of the trigger, migration 0024.
REMOVED_PERSON = "nothing can be added to a removed person"


class AppError(Exception):
    def __init__(
        self,
        code: str,
        status_code: int = status.HTTP_400_BAD_REQUEST,
        headers: dict[str, str] | None = None,
        **params: Any,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.status_code = status_code
        self.headers = headers
        self.params = params


def not_found() -> AppError:
    return AppError("resource.not_found", status.HTTP_404_NOT_FOUND)


def forbidden() -> AppError:
    return AppError("auth.forbidden", status.HTTP_403_FORBIDDEN)


_PYDANTIC_TYPE_TO_KEY = {
    "missing": "validation.field_required",
    "string_too_short": "validation.string_too_short",
    "string_too_long": "validation.string_too_long",
    "value_error": "validation.invalid_value",
    "enum": "validation.invalid_choice",
    "literal_error": "validation.invalid_choice",
}


def _field_error(err: dict[str, Any]) -> dict[str, Any]:
    loc = [str(p) for p in err.get("loc", ()) if p not in ("body", "query", "path")]
    ctx = err.get("ctx") or {}
    err_type = str(err.get("type", ""))
    key = _PYDANTIC_TYPE_TO_KEY.get(err_type, "validation.invalid_value")
    msg = str(err.get("msg", ""))
    if err_type == "value_error" and "email" in msg.lower():
        key = "validation.invalid_email"
    # Custom validators raise ValueError with an i18n key as message.
    if err_type == "value_error" and isinstance(ctx.get("error"), ValueError):
        candidate = str(ctx["error"])
        if candidate.startswith("validation."):
            key = candidate
    params: dict[str, Any] = {k: v for k, v in ctx.items() if isinstance(v, int | str)}
    params.pop("locale", None)
    return {"field": ".".join(loc), "code": key, "message": t(key, None, **params)}


def _body(code: str, fields: list[dict[str, Any]] | None = None, **params: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {"code": code, "message": t(code, **params)}
    if fields:
        payload["fields"] = fields
    return {"error": payload}


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(_: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(
            _body(exc.code, **exc.params), status_code=exc.status_code, headers=exc.headers
        )

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        fields = [_field_error(dict(e)) for e in exc.errors()]
        return JSONResponse(
            _body("validation.failed", fields), status_code=status.HTTP_422_UNPROCESSABLE_CONTENT
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {
            404: "resource.not_found",
            401: "auth.not_authenticated",
            403: "auth.forbidden",
            405: "validation.invalid_value",
        }.get(exc.status_code, "server.internal_error")
        return JSONResponse(_body(code), status_code=exc.status_code)

    # Sprint 04.2: database unreachable (observed in the Compose run: without this the
    # driver error escaped the middleware and the connection was dropped with no HTTP
    # response). A controlled 503 in the uniform format; driver details stay in the
    # server log only.
    @app.exception_handler(OperationalError)
    async def _database_unavailable(request: Request, exc: OperationalError) -> JSONResponse:
        logger.error(
            "Database unavailable on %s %s: %s",
            request.method,
            request.url.path,
            type(exc.orig).__name__ if exc.orig is not None else type(exc).__name__,
        )
        return JSONResponse(
            _body("server.unavailable"),
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            headers={"Retry-After": "5"},
        )

    # Sprint 23: the store of the files does not answer. Nothing is known about the file.
    @app.exception_handler(ClientError)
    @app.exception_handler(BotoCoreError)
    async def _storage_unavailable(request: Request, exc: Exception) -> JSONResponse:
        code = getattr(exc, "response", {}).get("Error", {}).get("Code", type(exc).__name__)
        logger.error("Storage unavailable on %s %s: %s", request.method, request.url.path, code)
        return JSONResponse(
            _body("server.unavailable"),
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            headers={"Retry-After": "5"},
        )

    # Sprint 19: a person can be removed between the reading and the writing of a request.
    # The database refuses the write (``removed_person_guard``); for the caller they are gone.
    @app.exception_handler(ProgrammingError)
    async def _database_refused(request: Request, exc: ProgrammingError) -> JSONResponse:
        if REMOVED_PERSON in str(exc.orig):
            return JSONResponse(_body("resource.not_found"), status_code=404)
        logger.error("Unhandled error on %s %s", request.method, request.url.path, exc_info=exc)
        return JSONResponse(_body("server.internal_error"), status_code=500)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(_body("server.internal_error"), status_code=500)
