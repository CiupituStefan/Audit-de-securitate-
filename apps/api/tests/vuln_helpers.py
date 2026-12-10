"""Deterministic feed serving for Sprint 05 tests.

The responses are the *real* NVD / CISA KEV / FIRST EPSS documents downloaded on
2026-12-10 and versioned in tests/fixtures/vuln (see its README). They are served through
``httpx.MockTransport`` so the tests are deterministic and need no network; the real
services are exercised separately by tests/test_vuln_live.py (opt-in).
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from app.services.vuln.http import FeedClient

FIXTURES = Path(__file__).parent / "fixtures" / "vuln"


def load(name: str) -> Any:
    return copy.deepcopy(json.loads((FIXTURES / name).read_text()))


Handler = Callable[[httpx.Request], httpx.Response]


class Recorder:
    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []
        self.sleeps: list[float] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)

    def client(self, *, max_retries: int = 3, max_bytes: int = 64 * 1024 * 1024) -> FeedClient:
        return FeedClient(
            timeout=5,
            max_retries=max_retries,
            max_bytes=max_bytes,
            transport=httpx.MockTransport(self),
            sleep=self.sleeps.append,
        )


def json_response(
    data: Any, status: int = 200, headers: dict[str, str] | None = None
) -> httpx.Response:
    return httpx.Response(status, json=data, headers=headers or {})


def nvd_single(cve_file: str) -> Handler:
    data = load(cve_file)
    return lambda _r: json_response(data)
