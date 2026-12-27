"""Violations of the pages' Content-Security-Policy, reported by browsers (Sprint 15).

``POST /security/csp-reports`` has no session: a browser sends the report on its own, also
from the sign-in page. Anyone can therefore send anything, so:

* the body is limited, and so is the number per client address and in total. Above the
  limit reports are dropped in silence, without a trace in the audit log, which would
  otherwise be the thing being flooded;
* only four fields reach the log (rule, page, what was blocked, line), reduced to a known
  shape. Never a query string, a script sample or an address outside its host.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Request, Response, status

from app.api.deps import Ctx
from app.core.config import get_settings
from app.core.rate_limit import get_rate_limiter

logger = logging.getLogger("cyberaudit.csp")
router = APIRouter(prefix="/security", tags=["security"])

MAX_BODY = 16 * 1024
TOTAL_FACTOR = 20  # the limit for all addresses together

_RULE = re.compile(r"^[a-z-]{3,40}$")
_WORD = re.compile(r"^[a-z-]{2,30}$")
_UNSAFE = re.compile(r"[^A-Za-z0-9._~/@%+-]")


def _path(value: Any) -> str:
    """The path of an address, without origin, query or fragment."""
    if not isinstance(value, str):
        return "-"
    try:
        path = urlsplit(value).path
    except ValueError:
        return "-"
    return _UNSAFE.sub("_", path)[:200] or "-"


def _blocked(value: Any) -> str:
    """``inline``, ``eval``, ``data`` or scheme and host."""
    if not isinstance(value, str) or not value:
        return "-"
    if _WORD.match(value):
        return value
    try:
        parts = urlsplit(value)
        host = parts.hostname or ""
    except ValueError:
        return "-"
    return f"{_UNSAFE.sub('_', parts.scheme)}://{_UNSAFE.sub('_', host)}"[:200]


async def _limited_body(request: Request) -> bytes | None:
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            return None
    return body


@router.post("/csp-reports", status_code=status.HTTP_204_NO_CONTENT)
async def csp_report(request: Request, ctx: Ctx) -> Response:
    done = Response(status_code=status.HTTP_204_NO_CONTENT)
    limit = get_settings().rate_limit_csp_reports_per_minute
    limiter = get_rate_limiter()
    if not limiter.hit(f"csp:ip:{ctx.ip_address}", limit, 60):
        return done
    if not limiter.hit("csp:all", limit * TOTAL_FACTOR, 60):
        return done
    body = await _limited_body(request)
    try:
        report = json.loads(body or b"")["csp-report"]
        rule = report.get("effective-directive") or report["violated-directive"].split(" ")[0]
        if not _RULE.match(rule):
            return done
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError):
        return done
    line = report.get("line-number")
    logger.warning(
        "csp violation rule=%s page=%s blocked=%s line=%s enforced=%s",
        rule,
        _path(report.get("document-uri")),
        _blocked(report.get("blocked-uri")),
        line if isinstance(line, int) and 0 <= line < 10**7 else "-",
        report.get("disposition") != "report",
    )
    return done
