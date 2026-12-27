"""Requests to an identity provider whose address a customer typed.

The address must not become a way into the internal network:

* ``https`` only, no credentials, query or fragment in the address;
* the name is resolved here, **every** address it has must be public, and the connection
  goes to the address that was checked (a second DNS answer cannot change it), while TLS
  still verifies the name;
* redirects are never followed; time and size are bounded.

With ``CA_SSO_PROXY_URL`` the egress proxy resolves the name, so the check above covers
only literal addresses and the proxy's allow-list is the control. The process-wide
``HTTP(S)_PROXY`` variables are never used.

``CA_SSO_TEST_ISSUERS`` (development and tests only) names exact issuers that may use
http or a private address; everything they publish must stay on the same origin.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlencode, urlsplit

import httpcore

from app.core.config import get_settings
from app.core.sso import SsoError
from app.services.technical.netpolicy import is_cloud_target_allowed

logger = logging.getLogger("cyberaudit.sso")

USER_AGENT = "cyberaudit-sso/1"
URL_MAX = 500


class SsoFailure(Exception):  # noqa: N818 (an outcome with a closed reason)
    """A sign-in that stops. ``detail`` is for the audit log: never a token, a code or a
    secret."""

    def __init__(self, reason: SsoError, detail: str | None = None) -> None:
        super().__init__(reason.value)
        self.reason = reason
        self.detail = (detail or "")[:200] or None


@dataclass(frozen=True)
class Answer:
    status: int
    data: dict[str, Any]


def _origin(url: str) -> tuple[str, str, int]:
    p = urlsplit(url)
    return p.scheme, (p.hostname or "").lower(), p.port or (443 if p.scheme == "https" else 80)


def is_test_origin(url: str) -> bool:
    s = get_settings()
    return s.is_dev_like and any(_origin(url) == _origin(i) for i in s.sso_test_issuers)


def check_url(url: str, *, query: bool = False) -> str:
    """The shape of an address, before any request. Raises ``ADDRESS_REFUSED``."""
    refused = SsoFailure(SsoError.ADDRESS_REFUSED, "address not allowed")
    if len(url) > URL_MAX or any(c.isspace() or ord(c) < 33 or ord(c) > 126 for c in url):
        raise refused
    try:
        p = urlsplit(url)
        port = p.port
    except ValueError:
        raise refused from None
    if (
        not p.hostname
        or "@" in p.netloc
        or "\\" in url
        or p.fragment
        or "#" in url
        or (("?" in url) and not query)
        or port == 0
    ):
        raise refused
    if is_test_origin(url):
        return url
    if p.scheme != "https":
        raise refused
    literal = _literal(p.hostname)
    if literal is not None and not is_cloud_target_allowed(literal):
        raise refused
    if literal is None and "." not in p.hostname:
        raise refused  # an internal short name
    return url


def _literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def resolve_public(host: str, port: int) -> str:
    """One checked address of ``host``. A single internal address refuses the name: a mix
    of public and internal answers has no honest reason."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise SsoFailure(SsoError.PROVIDER_UNAVAILABLE, "name not resolved") from None
    found = [ipaddress.ip_address(str(i[4][0]).split("%", 1)[0]) for i in infos]
    if not found or not all(is_cloud_target_allowed(a) for a in found):
        raise SsoFailure(SsoError.ADDRESS_REFUSED, "name points to a non-public address")
    v4 = [a for a in found if a.version == 4]
    return str((v4 or found)[0])


class _PinnedBackend(httpcore.NetworkBackend):
    """Resolves, checks and connects in one step."""

    def __init__(self) -> None:
        self._real = httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        address = resolve_public(host, port)
        return self._real.connect_tcp(address, port, timeout, local_address, socket_options)


def _ssl_context() -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=get_settings().sso_ca_bundle or None)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _pool(url: str) -> httpcore.ConnectionPool:
    s = get_settings()
    if is_test_origin(url):
        return httpcore.ConnectionPool()
    if s.sso_proxy_url:
        proxy = urlsplit(s.sso_proxy_url)
        auth = None
        if proxy.username:
            auth = (unquote(proxy.username), unquote(proxy.password or ""))
        bare = f"{proxy.scheme}://{proxy.hostname}:{proxy.port or 3128}"
        return httpcore.HTTPProxy(proxy_url=bare, proxy_auth=auth, ssl_context=_ssl_context())
    return httpcore.ConnectionPool(ssl_context=_ssl_context(), network_backend=_PinnedBackend())


def _request(method: str, url: str, headers: dict[str, str], body: bytes | None) -> Answer:
    s = get_settings()
    check_url(url, query=True)
    deadline = time.monotonic() + s.sso_timeout_seconds
    timeout = dict.fromkeys(("connect", "read", "write", "pool"), s.sso_timeout_seconds)
    sent = {
        "Host": urlsplit(url).netloc,
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
        "Accept-Encoding": "identity",
        **headers,
    }
    chunks: list[bytes] = []
    size = 0
    try:
        with (
            _pool(url) as pool,
            pool.stream(
                method,
                url,
                headers=list(sent.items()),
                content=body,
                extensions={"timeout": timeout},
            ) as response,
        ):
            status = response.status
            if 300 <= status < 400:
                raise SsoFailure(SsoError.ADDRESS_REFUSED, "redirect refused")
            for chunk in response.iter_stream():
                size += len(chunk)
                if size > s.sso_max_response_bytes:
                    raise SsoFailure(SsoError.PROVIDER_INVALID, "answer too large")
                if time.monotonic() > deadline:
                    raise SsoFailure(SsoError.PROVIDER_UNAVAILABLE, "answer too slow")
                chunks.append(chunk)
    except SsoFailure:
        raise
    except (httpcore.TimeoutException, httpcore.NetworkError, httpcore.ProtocolError) as exc:
        raise SsoFailure(SsoError.PROVIDER_UNAVAILABLE, type(exc).__name__) from None
    except (httpcore.ProxyError, httpcore.UnsupportedProtocol, OSError) as exc:
        raise SsoFailure(SsoError.PROVIDER_UNAVAILABLE, type(exc).__name__) from None
    if status >= 500 or status == 429:
        raise SsoFailure(SsoError.PROVIDER_UNAVAILABLE, f"status {status}")
    try:
        data = json.loads(b"".join(chunks))
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict):
        if 200 <= status < 300:
            raise SsoFailure(SsoError.PROVIDER_INVALID, "not a JSON object")
        data = {}
    return Answer(status, data)


def get_json(url: str) -> dict[str, Any]:
    answer = _request("GET", url, {}, None)
    if answer.status != 200:
        raise SsoFailure(SsoError.PROVIDER_UNAVAILABLE, f"status {answer.status}")
    return answer.data


def post_form(url: str, form: dict[str, str], basic: tuple[str, str] | None) -> Answer:
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if basic is not None:
        # RFC 6749 §2.3.1: both parts form-encoded before the base64.
        pair = ":".join(urlencode({"": v})[1:] for v in basic)
        headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
    return _request("POST", url, headers, urlencode(form).encode())
