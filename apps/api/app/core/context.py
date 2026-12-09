"""Per-request context (request id, client ip, user agent)."""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Request


@dataclass(frozen=True)
class RequestContext:
    request_id: str | None
    ip_address: str | None
    user_agent: str | None


def request_context(request: Request) -> RequestContext:
    ua = request.headers.get("user-agent")
    return RequestContext(
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        user_agent=ua[:500] if ua else None,
    )
