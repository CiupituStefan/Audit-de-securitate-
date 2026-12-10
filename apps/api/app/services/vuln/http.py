"""Bounded, polite HTTP client for the official vulnerability feeds.

* fixed timeouts; retries only on timeouts, connection errors, 429 and 5xx, with
  exponential backoff that honours ``Retry-After`` (capped);
* a hard cap on the response size (streamed, so an oversized answer is cut off);
* a minimum interval between requests per source (NVD public rate limit);
* nothing secret is logged: the NVD key travels in a header and log lines carry only the
  host, path, status and attempt number.

Tests inject an ``httpx.MockTransport`` that serves the versioned real fixtures in
``tests/fixtures/vuln`` (deterministic, no network); ``tests/test_vuln_live.py`` talks
to the real services and is opt-in.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Any

import httpx

logger = logging.getLogger("cyberaudit.vuln.feeds")

RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
MAX_RETRY_AFTER_SECONDS = 60.0
USER_AGENT = "CYBERAUDIT-PRO-vuln-intel/0.5 (+feed sync; read-only)"


class FeedError(Exception):
    """A feed could not be read. ``code`` is safe to store and display."""

    def __init__(self, code: str, detail: str | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.detail = (detail or "")[:300] or None


@dataclass(frozen=True)
class FeedResponse:
    status: int
    data: Any  # parsed JSON (None for 304)
    headers: Mapping[str, str]
    sha256: str | None
    size: int


def _retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    return max(0.0, when.timestamp() - time.time())


class FeedClient:
    def __init__(
        self,
        *,
        timeout: float,
        max_retries: int,
        max_bytes: int,
        min_interval: float = 0.0,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._client = httpx.Client(
            timeout=httpx.Timeout(timeout),
            transport=transport,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            follow_redirects=False,
        )
        self.max_retries = max_retries
        self.max_bytes = max_bytes
        self.min_interval = min_interval
        self._sleep = sleep
        self._clock = clock
        self._last: float | None = None
        self.requests = 0

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> FeedClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _throttle(self) -> None:
        if self._last is not None and self.min_interval > 0:
            wait = self.min_interval - (self._clock() - self._last)
            if wait > 0:
                self._sleep(wait)
        self._last = self._clock()

    def _read(self, response: httpx.Response) -> bytes:
        declared = response.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > self.max_bytes:
            raise FeedError("too_large", f"content-length {declared}")
        chunks: list[bytes] = []
        total = 0
        for chunk in response.iter_bytes():
            total += len(chunk)
            if total > self.max_bytes:
                raise FeedError("too_large", f"more than {self.max_bytes} bytes")
            chunks.append(chunk)
        return b"".join(chunks)

    def get_json(
        self,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> FeedResponse:
        target = httpx.URL(url)
        attempt = 0
        while True:
            attempt += 1
            self._throttle()
            self.requests += 1
            delay: float | None = None
            try:
                with self._client.stream(
                    "GET", url, params=dict(params or {}), headers=dict(headers or {})
                ) as response:
                    status = response.status_code
                    logger.info(
                        "feed request host=%s path=%s status=%s attempt=%s",
                        target.host,
                        target.path,
                        status,
                        attempt,
                    )
                    if status == 304:
                        return FeedResponse(304, None, dict(response.headers), None, 0)
                    if status in RETRY_STATUSES:
                        delay = _retry_after(response.headers.get("retry-after"))
                        error = FeedError(
                            "rate_limited" if status == 429 else "unavailable", f"HTTP {status}"
                        )
                    elif status != 200:
                        raise FeedError(f"http_{status}")
                    else:
                        body = self._read(response)
                        try:
                            data = json.loads(body)
                        except (ValueError, UnicodeDecodeError) as exc:
                            raise FeedError("invalid_json", str(exc)) from None
                        return FeedResponse(
                            200,
                            data,
                            dict(response.headers),
                            hashlib.sha256(body).hexdigest(),
                            len(body),
                        )
            except httpx.TimeoutException:
                error = FeedError("timeout")
            except httpx.TransportError as exc:
                error = FeedError("unavailable", type(exc).__name__)
            if attempt > self.max_retries:
                raise error
            backoff = delay if delay is not None else 2.0 ** (attempt - 1)
            self._sleep(min(backoff, MAX_RETRY_AFTER_SECONDS))
