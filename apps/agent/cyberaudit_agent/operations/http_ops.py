"""http.headers and http.redirects: a few ordinary GET requests.

Each request connects to the guard-validated address with the original host name as
SNI / Host header. Redirects are never followed automatically: every hop is parsed,
limited to http/https, restricted to the task's own host name (destination allowlist),
re-resolved and re-validated by the guard, and counted against ``max_redirects``.
Response bodies are read up to ``max_response_bytes`` and discarded; cookie *values*
are never recorded, only their names and flags.
"""

from __future__ import annotations

import http.client
import ssl
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

from cyberaudit_agent.netguard import GuardError
from cyberaudit_agent.operations.base import (
    FAILED,
    INCOMPLETE,
    SUCCESS,
    UNAVAILABLE,
    OpContext,
    OpResult,
)

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "server",
    "x-powered-by",
)
USER_AGENT = "CYBERAUDIT-PRO-Agent/0.4 (authorised security assessment)"


@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, str]
    cookies: list[dict[str, Any]]
    location: str | None
    ip: str


def _cookies(values: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for raw in values[:20]:
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0][:100]
        flags = {p.split("=", 1)[0].lower(): p for p in parts[1:]}
        samesite = flags.get("samesite")
        out.append(
            {
                "name": name,
                "secure": "secure" in flags,
                "httponly": "httponly" in flags,
                "samesite": samesite.split("=", 1)[1] if samesite and "=" in samesite else None,
            }
        )
    return out


def fetch(ctx: OpContext, url: str) -> Response:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise GuardError("url_scheme_forbidden")
    host = parts.hostname
    default = 443 if parts.scheme == "https" else 80
    port = parts.port or default
    if port != default:
        raise GuardError("port_not_allowed")  # only the standard web ports
    sock, addr = ctx.connect(host, ctx.port(port))  # registered: aborted on stop/timeout
    try:
        if parts.scheme == "https":
            tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            # Header inspection must work even with an invalid certificate; the
            # certificate itself is assessed by tls.certificate.
            tls_ctx.check_hostname = False
            tls_ctx.verify_mode = ssl.CERT_NONE
            # wrap_socket() takes over the descriptor immediately: register the TLS
            # socket *before* the handshake so a stop can abort a stalled handshake.
            plain = sock
            sock = tls_ctx.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
            ctx.scope.discard_socket(plain)
            ctx.scope.add_socket(sock)
            sock.do_handshake()
            ctx.check()
        conn = http.client.HTTPConnection(host, port, timeout=ctx.timeout())
        conn.sock = sock  # already connected to the validated address
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        conn.request(
            "GET",
            path,
            headers={
                "Host": host,
                "User-Agent": USER_AGENT,
                "Accept": "*/*",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        resp.read(ctx.max_bytes)  # bounded, discarded
        ctx.check()  # a stop/timeout during the read discards this response
        headers = {
            k.lower(): v[:1000] for k, v in resp.getheaders() if k.lower() in SECURITY_HEADERS
        }
        cookies = _cookies(resp.headers.get_all("Set-Cookie") or [])
        location = resp.getheader("Location")
        status = resp.status
        conn.close()
    finally:
        ctx.release(sock)
    return Response(url, status, headers, cookies, location, str(addr))


def headers(ctx: OpContext, host: str) -> OpResult:
    ctx.check()
    errors: list[str] = []
    for url in (f"https://{host}/", f"http://{host}/"):
        try:
            r = fetch(ctx, url)
        except GuardError:
            raise
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            errors.append(f"{url}:{type(exc).__name__}")
            continue
        raw = {
            "url": url,
            "final_url": url,
            "status": r.status,
            "ip": r.ip,
            "headers": r.headers,
            "cookies": r.cookies,
            "errors": errors,
        }
        outcome = SUCCESS if url.startswith("https") else INCOMPLETE
        return OpResult(
            "http.headers",
            host,
            outcome,
            raw,
            error_code=None if outcome == SUCCESS else "no_https",
        )
    return OpResult(
        "http.headers",
        host,
        UNAVAILABLE,
        {"url": None, "errors": errors},
        error_code="http_unreachable",
    )


def redirects(ctx: OpContext, host: str) -> OpResult:
    url = f"http://{host}/"
    chain: list[dict[str, Any]] = []
    blocked: str | None = None
    for _ in range(ctx.max_redirects + 1):
        ctx.check()
        try:
            r = fetch(ctx, url)
        except GuardError as exc:
            blocked = f"guard:{exc}"
            break
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            raw = {"start_url": f"http://{host}/", "chain": chain, "error": type(exc).__name__}
            outcome = UNAVAILABLE if not chain else INCOMPLETE
            return OpResult("http.redirects", host, outcome, raw, error_code="http_unreachable")
        chain.append({"url": url, "status": r.status, "location": (r.location or "")[:500] or None})
        if r.status not in (301, 302, 303, 307, 308) or not r.location:
            break
        nxt = urljoin(url, r.location)
        target = urlsplit(nxt)
        if target.scheme not in ("http", "https"):
            blocked = "scheme_forbidden"
            break
        if (target.hostname or "").lower().rstrip(".") != host.lower().rstrip("."):
            blocked = "off_target_host"  # destination allowlist = the authorised host
            break
        url = nxt
    else:
        blocked = "too_many_redirects"
    final = chain[-1]["url"] if chain else url
    result: dict[str, Any] = {
        "start_url": f"http://{host}/",
        "chain": chain,
        "final_url": final,
        "https_enforced": bool(chain) and str(final).startswith("https://"),
        "redirect_blocked": blocked,
    }
    if blocked and blocked.startswith("guard:"):
        return OpResult(
            "http.redirects", host, FAILED, result, error_code="redirect_target_forbidden"
        )
    if blocked in ("too_many_redirects",):
        return OpResult("http.redirects", host, INCOMPLETE, result, error_code=blocked)
    return OpResult("http.redirects", host, SUCCESS, result)
