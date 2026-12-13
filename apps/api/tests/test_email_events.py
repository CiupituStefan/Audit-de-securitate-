"""Sprint 06.4 (R32): bounces and complaints of outgoing email.

* the provider callback is authenticated (HMAC-SHA256, 5-minute window), refused
  signatures are audited, and the endpoint does not exist while no secret is set;
* a permanent failure (5.x.x) or a complaint suppresses the address (hash only); a
  transient failure (4.x.x) does not; the same event twice is idempotent;
* RFC 3464 delivery status notifications and RFC 5965 abuse reports are understood;
* delivery skips a suppressed address without opening an SMTP connection;
* only a platform administrator can look up or lift a suppression, with a reason,
  and the lift is audited.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import time
from typing import Any

import pytest
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.rbac import Role
from app.models import AuditEvent
from app.models.email import EmailSuppression
from app.services import email_events, mailer

API = "/api/v1"
SECRET = "webhook-test-secret-value-0123456789"


def _with(**overrides: Any):  # type: ignore[no-untyped-def]
    from app.core.config import get_settings

    return get_settings().model_copy(update=overrides)


@pytest.fixture
def webhook(monkeypatch: pytest.MonkeyPatch) -> None:
    s = _with(email_webhook_secret=SecretStr(SECRET))
    monkeypatch.setattr("app.api.routes.email_events.get_settings", lambda: s)


def _sign(body: bytes, ts: int | None = None, secret: str = SECRET) -> dict[str, str]:
    ts = int(time.time()) if ts is None else ts
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return {"X-CA-Timestamp": str(ts), "X-CA-Signature": sig}


def _post(client, body: bytes, ctype: str, headers: dict[str, str] | None = None):  # type: ignore[no-untyped-def]
    return client.post(
        f"{API}/email/events",
        content=body,
        headers={"Content-Type": ctype, **(headers if headers is not None else _sign(body))},
    )


def _json(events: list[dict[str, Any]]) -> bytes:
    return json.dumps({"events": events}).encode()


def _row(db: Session, address: str) -> EmailSuppression | None:
    db.expire_all()
    return db.get(EmailSuppression, email_events.address_hash(address))


def test_webhook_absent_without_secret(client) -> None:  # type: ignore[no-untyped-def]
    body = _json([{"type": "bounce", "recipient": "a@example.org", "status": "5.1.1"}])
    assert _post(client, body, "application/json").status_code == 404


def test_hard_bounce_suppresses_and_is_idempotent(client, db: Session, webhook) -> None:  # type: ignore[no-untyped-def]
    body = _json([{"type": "bounce", "recipient": "Gone@Example.org", "status": "5.1.1"}])
    r = _post(client, body, "application/json")
    assert r.status_code == 202, r.text
    assert r.json()["suppressed"] == 1
    row = _row(db, "gone@example.org")
    assert row is not None and row.reason == "hard_bounce" and row.events == 1
    assert row.status_code == "5.1.1" and row.recipient_domain == "example.org"
    # The address itself is never stored.
    assert "gone" not in json.dumps(
        {c.name: str(getattr(row, c.name)) for c in EmailSuppression.__table__.columns}
    )
    assert email_events.is_suppressed(db, "gone@example.org")
    again = _post(client, body, "application/json")
    assert again.status_code == 202
    assert _row(db, "gone@example.org").events == 2  # type: ignore[union-attr]
    audit = db.scalars(select(AuditEvent).where(AuditEvent.action == "email.suppressed")).all()
    assert audit and all("gone" not in json.dumps(a.details) for a in audit)


def test_transient_and_delivered_do_not_suppress(client, db: Session, webhook) -> None:  # type: ignore[no-untyped-def]
    body = _json(
        [
            {"type": "bounce", "recipient": "full@example.org", "status": "4.2.2"},
            {"type": "bounce", "recipient": "soft@example.org"},
            {"type": "delivered", "recipient": "ok@example.org"},
            {"type": "unknown", "recipient": "x@example.org"},
            {"type": "bounce", "recipient": "not-an-address", "status": "5.1.1"},
        ]
    )
    r = _post(client, body, "application/json")
    assert r.status_code == 202
    assert r.json() == {"events": 3, "suppressed": 0, "transient": 2, "delivered": 1}
    for a in ("full@example.org", "soft@example.org", "ok@example.org"):
        assert _row(db, a) is None


def test_bad_or_old_signature_refused_and_audited(client, db: Session, webhook) -> None:  # type: ignore[no-untyped-def]
    body = _json([{"type": "complaint", "recipient": "victim@example.org"}])
    wrong_secret = _post(client, body, "application/json", _sign(body, secret="other-secret"))
    too_old = _post(client, body, "application/json", _sign(body, ts=int(time.time()) - 400))
    missing = _post(client, body, "application/json", {})
    tampered = _post(
        client, body + b" ", "application/json", _sign(body)
    )  # signature of another body
    for r in (wrong_secret, too_old, missing, tampered):
        assert r.status_code == 401
        assert r.json()["error"]["code"] == "email.signature_invalid"
    assert _row(db, "victim@example.org") is None
    rejected = db.scalars(
        select(AuditEvent).where(AuditEvent.action == "email.webhook_rejected")
    ).all()
    assert len(rejected) == 4 and all(a.outcome == "denied" for a in rejected)


def test_unsupported_or_invalid_payload(client, webhook) -> None:  # type: ignore[no-untyped-def]
    assert _post(client, b"hello", "text/plain").status_code == 415
    assert _post(client, b"{not json", "application/json").status_code == 400


def test_oversized_payload_refused(client, webhook) -> None:  # type: ignore[no-untyped-def]
    body = b"x" * ((1 << 20) + 1)
    assert _post(client, body, "application/json").status_code == 413


DSN = b"""From: MAILER-DAEMON@mx.example.net
To: bounces@pilot.test
Subject: Undelivered Mail Returned to Sender
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary="B1"

--B1
Content-Type: text/plain

The mail system could not deliver your message.

--B1
Content-Type: message/delivery-status

Reporting-MTA: dns; mx.example.net
Arrival-Date: Sun, 13 Dec 2026 10:00:00 +0000

Final-Recipient: rfc822; nobody@example.net
Original-Recipient: rfc822;nobody@example.net
Action: failed
Status: 5.1.1
Diagnostic-Code: smtp; 550 5.1.1 user unknown

Final-Recipient: rfc822; later@example.net
Action: delayed
Status: 4.4.1

--B1
Content-Type: text/rfc822-headers

Message-ID: <abc123@pilot.test>
Subject: Invitation

--B1--
"""

ARF = b"""From: abuse@isp.example.com
To: bounces@pilot.test
Subject: Abuse report
MIME-Version: 1.0
Content-Type: multipart/report; report-type=feedback-report; boundary="F1"

--F1
Content-Type: text/plain

This is an email abuse report.

--F1
Content-Type: message/feedback-report

Feedback-Type: abuse
User-Agent: ExampleFBL/1.0
Version: 1
Original-Rcpt-To: <angry@example.com>

--F1
Content-Type: message/rfc822

Message-ID: <def456@pilot.test>
From: no-reply@pilot.test
To: angry@example.com
Subject: Report ready

body
--F1--
"""


def test_dsn_and_arf_parsing() -> None:
    dsn = email_events.parse_message(DSN)
    assert [(e.kind, e.recipient, e.status) for e in dsn] == [
        ("bounce", "nobody@example.net", "5.1.1"),
        ("bounce", "later@example.net", "4.4.1"),
    ]
    assert dsn[0].message_id == "<abc123@pilot.test>"
    arf = email_events.parse_message(ARF)
    assert [(e.kind, e.recipient) for e in arf] == [("complaint", "angry@example.com")]
    assert arf[0].message_id == "<def456@pilot.test>"
    assert email_events.parse_message(b"Subject: hi\n\nplain") == []


def test_dsn_and_arf_through_the_webhook(client, db: Session, webhook) -> None:  # type: ignore[no-untyped-def]
    r1 = _post(client, DSN, "message/rfc822")
    assert r1.status_code == 202 and r1.json()["suppressed"] == 1 and r1.json()["transient"] == 1
    r2 = _post(client, ARF, "message/rfc822")
    assert r2.status_code == 202 and r2.json()["suppressed"] == 1
    hard = _row(db, "nobody@example.net")
    assert hard is not None and hard.source == "dsn" and hard.reason == "hard_bounce"
    assert _row(db, "later@example.net") is None
    comp = _row(db, "angry@example.com")
    assert comp is not None and comp.reason == "complaint"


class _NoSMTP:
    def __init__(self, *a: Any, **k: Any) -> None:
        raise AssertionError("SMTP must not be opened for a suppressed address")


def test_deliver_skips_suppressed_address(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    email_events.apply_events(
        db, [email_events.MailEvent("bounce", "dead@example.org", "5.1.1")], source="webhook"
    )
    monkeypatch.setattr(
        "app.db.session.get_sessionmaker", lambda: lambda: contextlib.nullcontext(db)
    )
    monkeypatch.setattr(mailer.smtplib, "SMTP", _NoSMTP)
    monkeypatch.setattr(mailer, "_sent_store", lambda s: None)
    s = Settings(smtp_host="relay.test", smtp_from="no-reply@pilot.test", smtp_starttls=True)
    assert mailer.deliver("dead@example.org", "Subject", "Body", settings=s) == "suppressed"


def test_return_path_is_the_envelope_sender(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    class SMTP:
        def __init__(self, *a: Any, **k: Any) -> None:
            pass

        def __enter__(self):  # type: ignore[no-untyped-def]
            return self

        def __exit__(self, *a: Any) -> None:
            pass

        def starttls(self, context: Any = None) -> None:
            pass

        def sendmail(self, sender: str, rcpts: list[str], raw: bytes) -> dict[str, Any]:
            seen.append(sender)
            assert b"From: no-reply@pilot.test" in raw
            return {}

    monkeypatch.setattr(mailer, "_suppressed", lambda to: False)
    monkeypatch.setattr(mailer.smtplib, "SMTP", SMTP)
    monkeypatch.setattr(mailer, "_sent_store", lambda s: None)
    s = Settings(
        smtp_host="relay.test",
        smtp_from="no-reply@pilot.test",
        smtp_return_path="bounces@pilot.test",
        smtp_starttls=True,
    )
    assert mailer.deliver("someone@example.org", "S", "B", settings=s) == "sent"
    assert seen == ["bounces@pilot.test"]


def test_suppression_check_failure_does_not_block_mail(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken():  # type: ignore[no-untyped-def]
        raise RuntimeError("database down")

    monkeypatch.setattr("app.db.session.get_sessionmaker", broken)
    assert mailer._suppressed("x@example.org") is False


def test_lookup_and_lift_reserved_to_platform_admin(  # type: ignore[no-untyped-def]
    db: Session, make_org, make_user, session_for
) -> None:
    email_events.apply_events(
        db, [email_events.MailEvent("complaint", "lifted@example.org")], source="webhook"
    )
    org = make_org()
    owner = session_for(make_user(org, Role.CLIENT_ADMIN))
    admin = session_for(make_user(platform_admin=True))
    payload = {"address": "lifted@example.org", "reason": "mailbox recreated by client"}
    assert owner.post("/admin/email-suppressions/lookup", json=payload).status_code == 403
    assert owner.post("/admin/email-suppressions/lift", json=payload).status_code == 403

    looked = admin.post("/admin/email-suppressions/lookup", json={"address": "lifted@example.org"})
    assert looked.status_code == 200 and looked.json()["suppressed"] is True
    assert looked.json()["reason"] == "complaint"
    short = admin.post(
        "/admin/email-suppressions/lift", json={"address": "lifted@example.org", "reason": "x"}
    )
    assert short.status_code == 422
    lifted = admin.post("/admin/email-suppressions/lift", json=payload)
    assert lifted.status_code == 200 and lifted.json()["suppressed"] is False
    assert not email_events.is_suppressed(db, "lifted@example.org")
    assert admin.post("/admin/email-suppressions/lift", json=payload).status_code == 404
    ev = db.scalars(
        select(AuditEvent).where(AuditEvent.action == "admin.email_suppression_lifted")
    ).one()
    assert ev.actor_user_id == admin.user.id
    assert ev.details["reason"] == "mailbox recreated by client"
    assert "lifted@" not in json.dumps(ev.details)

    # A new permanent failure suppresses it again.
    email_events.apply_events(
        db, [email_events.MailEvent("bounce", "lifted@example.org", "5.2.1")], source="dsn"
    )
    assert email_events.is_suppressed(db, "lifted@example.org")


def test_signature_helper_rejects_garbage() -> None:
    assert not email_events.verify_signature(SECRET, "not-a-number", b"x", "00")
    ts = str(int(time.time()))
    good = hmac.new(SECRET.encode(), f"{ts}.x".encode(), hashlib.sha256).hexdigest()
    assert email_events.verify_signature(SECRET, ts, b"x", good.upper())
    assert not email_events.verify_signature(SECRET, ts, b"y", good)
