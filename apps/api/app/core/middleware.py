"""HTTP middleware: request id, locale negotiation, security headers, origin check."""

from __future__ import annotations

import re
import uuid
from collections.abc import Awaitable, Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import get_settings
from app.core.i18n import negotiate_locale, set_locale, t
from app.core.logs import correlation_id

_REQUEST_ID = re.compile(r"^[A-Za-z0-9-]{8,64}$")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cache-Control": "no-store",
}


class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        incoming = request.headers.get("x-request-id", "")
        request.state.request_id = incoming if _REQUEST_ID.match(incoming) else str(uuid.uuid4())
        token = correlation_id.set(request.state.request_id)
        try:
            return await self._dispatch(request, call_next)
        finally:
            correlation_id.reset(token)

    async def _dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        set_locale(negotiate_locale(request.headers.get("accept-language")))

        # Origin check for state-changing requests (defence-in-depth against CSRF,
        # including login CSRF where no session exists yet).
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = request.headers.get("origin")
            if origin and origin not in get_settings().allowed_origins:
                return JSONResponse(
                    {
                        "error": {
                            "code": "auth.origin_rejected",
                            "message": t("auth.origin_rejected"),
                        }
                    },
                    status_code=403,
                )

        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        if not get_settings().is_dev_like:
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        return response
