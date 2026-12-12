"""Sprint 06.2 (R10): structured logs, correlation ids, redaction, audit export."""

from __future__ import annotations

import io
import json
import logging
from typing import Any

import pytest
from sqlalchemy.orm import Session

from app.core import logs
from app.services import audit_export
from app.services.audit import record_event


def _emit(fmt: str, msg: str, *args: Any, **extra: Any) -> str:
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.addFilter(logs.RedactingFilter())
    handler.setFormatter(
        logs.JsonFormatter("api", "test") if fmt == "json" else logs.TextFormatter()
    )
    lg = logging.getLogger("cyberaudit.test.logging")
    lg.handlers = [handler]
    lg.propagate = False
    lg.setLevel(logging.DEBUG)
    lg.info(msg, *args, extra=extra or None)
    return buf.getvalue()


SECRETS = [
    ("Authorization: Bearer abcdefghijklmnop.qrstu", "abcdefghijklmnop"),
    ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N", "eyJzdWIi"),
    ("login password=Hunter2-very-secret", "Hunter2"),
    ('{"api_key": "sk_live_123456789"}', "sk_live_123456789"),
    ("postgresql://migrator:S3cretPass@db:5432/app", "S3cretPass"),
    ("token=0123456789abcdef&x=1", "0123456789abcdef"),
    (
        "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIBkg\n-----END EC PRIVATE KEY-----",
        "MHcCAQEEIBkg",
    ),
]


@pytest.mark.parametrize(("text", "secret"), SECRETS)
def test_secrets_are_masked_in_messages_and_arguments(text: str, secret: str) -> None:
    assert secret not in _emit("json", text)
    assert secret not in _emit("text", "value: %s", text)
    assert logs.MASK in _emit("json", "%s", text)


def test_secret_extra_fields_and_exceptions_are_masked() -> None:
    out = json.loads(
        _emit("json", "x", client_secret="abc123secretvalue", details={"password": "p4ss"})
    )
    assert out["client_secret"] == logs.MASK and out["details"]["password"] == logs.MASK
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.addFilter(logs.RedactingFilter())
    handler.setFormatter(logs.JsonFormatter("api", "test"))
    lg = logging.getLogger("cyberaudit.test.exc")
    lg.handlers, lg.propagate = [handler], False
    try:
        raise RuntimeError("connect failed for postgresql://u:TopSecret99@h/db")
    except RuntimeError:
        lg.exception("boom")
    record = json.loads(buf.getvalue())
    assert "TopSecret99" not in buf.getvalue() and "RuntimeError" in record["exception"]


def test_json_line_shape_and_streams() -> None:
    token = logs.correlation_id.set("req-12345678")
    try:
        out = json.loads(_emit("json", "hello %s", "world"))
    finally:
        logs.correlation_id.reset(token)
    assert out["message"] == "hello world" and out["service"] == "api"
    assert out["correlation_id"] == "req-12345678" and out["stream"] == "app"
    assert out["ts"].endswith("Z") and len(out["ts"]) == 24
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.addFilter(logs.RedactingFilter())
    handler.setFormatter(logs.JsonFormatter("api", "test"))
    audit = logging.getLogger("cyberaudit.audit")
    saved = audit.handlers[:], audit.propagate, audit.level, audit.disabled
    # alembic's fileConfig (migrations run in-process in tests) disables loggers.
    audit.handlers, audit.propagate, audit.disabled = [handler], False, False
    audit.setLevel(logging.INFO)
    try:
        audit.info("audit action=x")
    finally:
        audit.handlers, audit.propagate = saved[0], saved[1]
        audit.setLevel(saved[2])
        audit.disabled = saved[3]
    assert json.loads(buf.getvalue())["stream"] == "audit"


def test_request_id_is_the_correlation_id_of_audit_events(client: Any, db: Session) -> None:
    r = client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.com", "password": "wrong-password-123"},
        headers={"X-Request-ID": "corr-abcdef12"},
    )
    assert r.headers["X-Request-ID"] == "corr-abcdef12"
    # Outside a request the worker's correlation id is recorded.
    token = logs.correlation_id.set("task-xyz12345")
    try:
        event = record_event(db, action="test.event", outcome="success")
    finally:
        logs.correlation_id.reset(token)
    assert event.request_id == "task-xyz12345"


def test_audit_export_chain_detects_tampering(db: Session) -> None:
    for i in range(3):
        record_event(db, action=f"test.chain{i}", outcome="success", details={"token": "t0k3n"})
    db.flush()
    lines = list(audit_export.export(db))
    assert lines and "t0k3n" not in "".join(lines)
    ok, count, last = audit_export.verify(lines)
    assert ok and count == len(lines)
    # Continuation: a second export after the last id continues the chain.
    last_id = json.loads(lines[-1])["event"]["id"]
    record_event(db, action="test.chain3", outcome="success")
    db.flush()
    more = list(audit_export.export(db, after_id=last_id, prev_hash=last))
    assert audit_export.verify(lines + more)[0]
    edited = lines[:]
    obj = json.loads(edited[1])
    obj["event"]["outcome"] = "failure"
    edited[1] = json.dumps(obj)
    assert audit_export.verify(edited)[:2] == (False, 1)
    assert audit_export.verify(lines[:1] + lines[2:])[0] is False  # a line removed
    assert audit_export.verify(list(reversed(lines)))[0] is False
