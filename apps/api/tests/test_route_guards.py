"""Sprint 15 — rules every route has to keep, also the ones added later.

* A write endpoint has a rate limit, or is on the short list below with the reason.
* Every answer carries a Content-Security-Policy that allows no script.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import agent_auth, ratelimit
from app.core import rate_limit
from app.core.config import get_settings
from app.main import create_app
from tests.conftest import API

UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}

# Limited inside the endpoint, before anything else: they have no signed-in person to count
# by. ``test_the_limit_inside_the_endpoint_works`` exercises every one of them.
LIMITED_INSIDE = {
    ("POST", "/auth/login"),
    ("POST", "/auth/password/forgot"),
    ("POST", "/auth/password/reset"),
    ("POST", "/auth/invitations/accept"),
    ("POST", "/auth/sso/start"),
    ("POST", "/auth/email-change/confirm"),
    ("POST", "/auth/email-change/stop"),
    ("POST", "/auth/key/options"),
    ("POST", "/auth/key"),
    ("POST", "/agent/enroll"),
    ("POST", "/email/events"),
    ("POST", "/reports/signature-callbacks/{provider_name}"),
    # Above the limit it answers 204 and drops the report (tests/test_csp_reports.py).
    ("POST", "/security/csp-reports"),
}
# With a session, limited inside the endpoint (tests/test_auth.py).
LIMITED_INSIDE_WITH_SESSION = {("POST", "/auth/mfa/verify")}
# No limit, on purpose.
UNLIMITED = {
    ("POST", "/auth/logout"): "closes the caller's own session; refusing it would be unsafe",
}


def routes(app: FastAPI) -> Iterator[Any]:
    for r in app.routes:
        if hasattr(r, "effective_route_contexts"):
            yield from r.effective_route_contexts()
        elif hasattr(r, "dependant"):
            yield r


def dependencies(dependant: Any) -> Iterator[Any]:
    for d in dependant.dependencies:
        yield d.call
        yield from dependencies(d)


def limited(route: Any) -> bool:
    return any(
        getattr(call, "__module__", "") == ratelimit.__name__
        or call is agent_auth.get_agent_identity  # Limit.AGENT, per agent
        for call in dependencies(route.dependant)
    )


def test_every_write_endpoint_has_a_rate_limit() -> None:
    writes = {
        (m, r.path.removeprefix(API)): r for r in routes(create_app()) for m in r.methods & UNSAFE
    }
    assert len(writes) > 200  # the walk really sees the application
    without = {key for key, r in writes.items() if not limited(r)}
    listed = LIMITED_INSIDE | LIMITED_INSIDE_WITH_SESSION | set(UNLIMITED)
    assert without - listed == set(), "add a limit (app/api/ratelimit.py)"
    assert listed - without == set(), "no longer an exception: take it off the list"


@pytest.mark.parametrize(
    ("method", "path"), sorted(LIMITED_INSIDE - {("POST", "/security/csp-reports")})
)
def test_the_limit_inside_the_endpoint_works(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, method: str, path: str
) -> None:
    body = {
        "/auth/login": {"email": "a@example.com", "password": "x"},
        "/auth/password/forgot": {"email": "a@example.com"},
        "/auth/password/reset": {"token": "t" * 40, "new_password": "Correct-Horse-9-Battery"},
        "/auth/invitations/accept": {"token": "t" * 40, "new_password": "Correct-Horse-9-Battery"},
        "/auth/email-change/confirm": {"token": "t" * 40},
        "/auth/email-change/stop": {"token": "t" * 40},
        "/auth/sso/start": {"email": "a@example.com", "locale": "en"},
        "/auth/key": {
            "id": "a" * 20,
            "client_data": "a" * 40,
            "authenticator_data": "a" * 60,
            "signature": "a" * 60,
        },
        "/agent/enroll": {"token": "t" * 40, "csr_pem": "c" * 200},
    }.get(path, {})
    monkeypatch.setattr(rate_limit.MemoryRateLimiter, "hit", lambda *_: False)
    # The agent gateway is in front of /agent/*; what is limited is what comes through it.
    secret = get_settings().agent_gateway_secret.get_secret_value()
    r = client.request(
        method,
        API + path.replace("{provider_name}", "sandbox"),
        json=body,
        headers={agent_auth.GATEWAY_HEADER: secret},
    )
    assert r.status_code == 429, r.text


def test_every_answer_carries_a_policy_without_scripts(client: TestClient) -> None:
    seen = 0
    for r in routes(client.app):  # type: ignore[arg-type]
        if "GET" not in r.methods:
            continue
        path = re.sub(r"\{[^}]+\}", str(uuid.uuid4()), r.path)
        policy = client.get(path).headers["Content-Security-Policy"]
        assert "default-src 'none'" in policy and "script" not in policy, path
        seen += 1
    assert seen > 120
    assert "default-src 'none'" in client.get("/nothing").headers["Content-Security-Policy"]
