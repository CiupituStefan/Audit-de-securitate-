"""Outgoing email (Sprint 06.3): TLS verification, login refused without TLS,
idempotent retries, content-free delivery log, DKIM signature verified by an
independent implementation (dkimpy)."""

from __future__ import annotations

import json
import logging
import ssl
from email import message_from_bytes
from typing import Any

import dkim
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.core.config import Settings
from app.services import mailer
from app.services.dkim import sign_message


class FakeSMTP:
    instances: list[FakeSMTP] = []

    def __init__(self, host: str, port: int, timeout: float) -> None:
        self.host, self.port = host, port
        self.calls: list[tuple[str, Any]] = []
        self.sent: list[bytes] = []
        FakeSMTP.instances.append(self)

    def __enter__(self) -> FakeSMTP:
        return self

    def __exit__(self, *a: Any) -> None:
        pass

    def starttls(self, context: ssl.SSLContext | None = None) -> None:
        self.calls.append(("starttls", context))

    def login(self, user: str, password: str) -> None:
        self.calls.append(("login", user))

    def sendmail(self, sender: str, rcpts: list[str], raw: bytes) -> dict[str, Any]:
        self.sent.append(raw)
        return {}


class MemoryStore:
    def __init__(self) -> None:
        self.data: dict[str, str] = {}

    def exists(self, key: str) -> bool:
        return key in self.data

    def set(self, key: str, value: str, nx: bool = False, ex: int | None = None) -> None:
        if not (nx and key in self.data):
            self.data[key] = value


def settings(**kw: Any) -> Settings:
    base = {
        "smtp_host": "relay.test",
        "smtp_port": 1025,
        "smtp_from": "no-reply@pilot.test",
        "smtp_username": "relay-user",
        "smtp_password": "relay-password-value",
        "smtp_starttls": True,
    }
    return Settings(**{**base, **kw})


@pytest.fixture(autouse=True)
def fake_smtp(monkeypatch):
    FakeSMTP.instances = []
    monkeypatch.setattr(mailer.smtplib, "SMTP", FakeSMTP)
    store = MemoryStore()
    monkeypatch.setattr(mailer, "_sent_store", lambda s: store)
    return store


def test_starttls_verifies_the_relay_certificate_and_host_name():
    assert mailer.deliver("a@b.test", "S", "B", settings=settings()) == "sent"
    smtp = FakeSMTP.instances[0]
    name, context = smtp.calls[0]
    assert name == "starttls"
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert smtp.calls[1] == ("login", "relay-user")


def test_login_without_tls_is_refused_outside_development():
    with pytest.raises(mailer.MailConfigError):
        staging = settings(smtp_starttls=False).model_copy(update={"environment": "staging"})
        mailer.deliver("a@b.test", "S", "B", settings=staging)
    assert FakeSMTP.instances == []


def test_a_retry_with_the_same_message_id_is_not_sent_twice():
    mid = mailer.new_message_id(settings())
    assert mailer.deliver("a@b.test", "S", "B", message_id=mid, settings=settings()) == "sent"
    assert mailer.deliver("a@b.test", "S", "B", message_id=mid, settings=settings()) == "duplicate"
    assert len(FakeSMTP.instances) == 1
    other = mailer.new_message_id(settings())
    assert other != mid
    assert mailer.deliver("a@b.test", "S", "B", message_id=other, settings=settings()) == "sent"
    sent = message_from_bytes(FakeSMTP.instances[0].sent[0])
    assert sent["Message-ID"] == mid


class Collect(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.INFO)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


def test_delivery_log_has_no_address_subject_or_body():
    handler = Collect()
    log = logging.getLogger("cyberaudit.mail")
    log.addHandler(handler)
    level, disabled = log.level, log.disabled
    log.setLevel(logging.INFO)
    log.disabled = False
    mailer.deliver(
        "Client.Person@Example.test",
        "Reset link subject",
        "token=abc-one-time-link",
        template="password_reset",
        settings=settings(),
    )
    log.removeHandler(handler)
    log.setLevel(level)
    log.disabled = disabled
    record = handler.records[-1]
    rendered = json.dumps(record.mail) + record.getMessage()
    assert "client.person" not in rendered.lower()
    assert "Reset link" not in rendered and "one-time" not in rendered
    assert record.mail["recipient_domain"] == "example.test"
    assert record.mail["template"] == "password_reset"
    assert len(record.mail["recipient_sha256"]) == 16


def test_disabled_smtp_sends_nothing():
    assert mailer.deliver("a@b.test", "S", "B", settings=settings(smtp_host=None)) == "disabled"
    assert FakeSMTP.instances == []


def _rsa_pem() -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private, public


def test_dkim_signature_verifies_with_an_independent_implementation():
    import base64

    private, public = _rsa_pem()
    s = settings(
        smtp_dkim_selector="pilot",
        smtp_dkim_domain="pilot.test",
        smtp_dkim_key=private.decode(),
    )
    msg = mailer.build_message(
        "client@example.test",
        "Raport de audit / Audit report — ă î ș ț",
        "Bună ziua,\n\nRaportul este disponibil.  \n\n\n",
        mailer.new_message_id(s),
        s,
    )
    raw = mailer.wire_bytes(msg, s)
    assert raw.startswith(b"DKIM-Signature: v=1; a=rsa-sha256;")
    record = b"v=DKIM1; k=rsa; p=" + base64.b64encode(public)

    def dns(name: bytes, timeout: int = 5) -> bytes:
        assert name == b"pilot._domainkey.pilot.test."
        return record

    assert dkim.verify(raw, dnsfunc=dns) is True
    # Any change to a signed header or to the body breaks the signature.
    assert dkim.verify(raw.replace(b"Raportul", b"Raportu1"), dnsfunc=dns) is False
    assert dkim.verify(raw.replace(b"client@example", b"attacker@example"), dnsfunc=dns) is False


def test_dkim_refuses_weak_keys():
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # noqa: S505 (the refusal is tested)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    msg = mailer.build_message("a@b.test", "S", "B", "<x@y>", settings())
    with pytest.raises(ValueError, match="2048"):
        sign_message(msg, selector="s", domain="d.test", private_key_pem=pem)


def test_delivery_failures_are_logged_for_alerting(monkeypatch):
    """Sprint 06.6: each failed attempt is a WARNING, the last one an ERROR (Loki rules
    MailDeliveryFailing / MailDeliveryFailed), with no address, subject or body."""
    import smtplib

    from app import worker

    def refuse(*a: Any, **kw: Any) -> str:
        raise smtplib.SMTPServerDisconnected("relay closed the connection")

    monkeypatch.setattr(mailer, "deliver", refuse)
    handler = Collect()
    log = logging.getLogger("cyberaudit.worker")
    log.addHandler(handler)
    level, disabled = log.level, log.disabled
    log.setLevel(logging.INFO)
    log.disabled = False
    try:
        result = worker.send_email.apply(
            args=("Client.Person@Example.test", "Subject line", "secret body"),
            kwargs={"message_id": "<m1@pilot.test>", "template": "invitation"},
        )
    finally:
        log.removeHandler(handler)
        log.setLevel(level)
        log.disabled = disabled
    assert result.failed()
    records = [r for r in handler.records if hasattr(r, "mail")]
    attempts = [r for r in records if r.getMessage() == "email delivery attempt failed"]
    final = [r for r in records if r.getMessage() == "email delivery failed permanently"]
    assert len(attempts) == worker.send_email.max_retries
    assert all(r.levelno == logging.WARNING for r in attempts)
    assert len(final) == 1 and final[0].levelno == logging.ERROR
    assert final[0].mail["attempt"] == worker.send_email.max_retries + 1
    assert final[0].mail["error"] == "SMTPServerDisconnected"
    rendered = " ".join(json.dumps(r.mail) for r in records)
    assert "client.person" not in rendered.lower()
    assert "Subject line" not in rendered and "secret body" not in rendered
