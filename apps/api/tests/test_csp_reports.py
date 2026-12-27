"""Sprint 15 — reports of the pages' Content-Security-Policy, sent by browsers."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import AuditEvent
from tests.conftest import API

PATH = f"{API}/security/csp-reports"


@pytest.fixture
def log(caplog: pytest.LogCaptureFixture) -> Iterator[pytest.LogCaptureFixture]:
    # alembic's fileConfig (migrations run in-process in tests) disables loggers.
    logging.getLogger("cyberaudit.csp").disabled = False
    with caplog.at_level(logging.WARNING, logger="cyberaudit.csp"):
        yield caplog


def lines(log: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in log.records if r.name == "cyberaudit.csp"]


def send(client: TestClient, **fields: Any) -> int:
    report = {
        "document-uri": "https://audit.example.com/ro/app/audits?q=Ana%20Pop#token=abc",
        "effective-directive": "script-src-elem",
        "blocked-uri": "https://attacker.example/x.js?victim=ana@example.com",
        "script-sample": "var salary = 100",
        "original-policy": "default-src 'none'",
        "line-number": 7,
        "disposition": "enforce",
        **fields,
    }
    r = client.post(
        PATH, json={"csp-report": report}, headers={"Content-Type": "application/csp-report"}
    )
    return r.status_code


def test_what_was_blocked_is_logged_without_personal_data(client: TestClient, log: Any) -> None:
    assert send(client) == 204  # no session needed
    assert lines(log) == [
        "csp violation rule=script-src-elem page=/ro/app/audits "
        "blocked=https://attacker.example line=7 enforced=True"
    ]
    log.clear()
    old = {"effective-directive": None, "violated-directive": "img-src 'self'"}
    assert send(client, **old, **{"blocked-uri": "inline", "disposition": "report"}) == 204
    assert "rule=img-src " in lines(log)[0]
    assert "blocked=inline" in lines(log)[0] and "enforced=False" in lines(log)[0]


def test_the_log_cannot_be_forged(client: TestClient, log: Any) -> None:
    fake = "/ro\n2026-01-01 INFO audit action=auth.login outcome=success"
    assert send(client, **{"document-uri": fake, "blocked-uri": f"x://{fake}"}) == 204
    assert send(client, **{"line-number": "7\nforged"}) == 204
    out = lines(log)
    assert len(out) == 2
    for line in out:
        assert "\n" not in line and "action=" not in line and "forged" not in line
    log.clear()
    assert send(client, **{"document-uri": "/" + "a" * 5000}) == 204
    assert len(lines(log)[0]) < 400


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"not json",
        b"[]",
        b"null",
        b'{"csp-report": 3}',
        b'{"csp-report": {}}',
        b'{"csp-report": {"effective-directive": "x y\\n"}}',
        b'{"csp-report": {"effective-directive": {"a": 1}}}',
        b"[" * 10_000,
        b'{"csp-report": {"effective-directive": "script-src", "x": "' + b"a" * 20_000 + b'"}}',
    ],
)
def test_anything_else_is_dropped(client: TestClient, log: Any, body: bytes) -> None:
    assert client.post(PATH, content=body).status_code == 204
    assert lines(log) == []


def test_a_flood_is_dropped_in_silence(
    client: TestClient, db: Session, log: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "rate_limit_csp_reports_per_minute", 3)
    events = db.scalar(select(func.count()).select_from(AuditEvent))
    assert {send(client) for _ in range(10)} == {204}
    assert len(lines(log)) == 3
    assert db.scalar(select(func.count()).select_from(AuditEvent)) == events
