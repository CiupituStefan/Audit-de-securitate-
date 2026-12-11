"""Sprint 06.1 (R24): qualified-signature architecture, without a real provider.

* ``validate_pades`` (the platform's own validation) against a throw-away test PKI:
  qualified only with QcCompliance + QcSSCD + a qualified trust anchor; tampering,
  revocation and unknown anchors fail.
* Callback authentication (HMAC, skew, replay).
* The asynchronous flow through the API with a fake remote provider that exists only
  in this test module: request -> PENDING -> authenticated callback -> the platform
  fetches and validates the document itself -> SIGNED; publication only when the
  validation says qualified. A provider claiming ``qualified`` is ignored.
* R26: the sandbox cannot be configured outside the test environment.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from app.core.config import Settings, get_settings
from app.core.rbac import Role
from app.services.reports import pdfa
from app.services.reports import render as rnd
from app.services.reports import signature as sig
from app.services.reports import workflow as wf
from app.services.reports.templates import Document
from tests import pki
from tests.conftest import API
from tests.test_reports import (  # noqa: F401
    Rep,
    act,
    approved,
    cloud,
    confirm,
    eng,
    privileged,
    rep,
)

SECRET = b"s" * 40


def _pdf() -> bytes:
    doc = Document(
        title="Raport",
        subtitle="ș",
        final=True,
        lang="ro",
        header="H",
        blocks=[
            {"t": "h1", "text": "Secțiune"},
            {"t": "p", "text": "Text ăîâșț", "style": "normal"},
        ],
    )
    return pdfa.to_pdfa(
        rnd.render_pdf(doc, pdfa.PROFILE),
        title="t",
        lang="ro",
        created=datetime(2026, 12, 11, tzinfo=UTC),
    )


@pytest.fixture(scope="module")
def good() -> pki.TestPki:
    return pki.build()


@pytest.fixture(scope="module")
def original() -> bytes:
    return _pdf()


def _anchors(p: pki.TestPki, qualified: bool = True) -> sig.TrustAnchors:
    return sig.TrustAnchors.from_json(p.anchors_json(qualified=qualified))


# --------------------------------------------------------------------------- validator


def test_qualified_signature_passes(good: pki.TestPki, original: bytes) -> None:
    signed = good.sign_pdf(original)
    out = sig.validate_pades(original, signed, _anchors(good))
    assert out["result"] == "PASSED", out
    assert out["qualified"] is True
    assert all(
        out["checks"][k] is True
        for k in (
            "original_preserved",
            "intact",
            "cryptographically_valid",
            "chain_trusted_and_not_revoked",
            "timestamp_trusted",
        )
    )
    assert (
        out["signer"]["subject"].endswith("Test Signer")
        or "Test Signer" in out["signer"]["subject"]
    )
    assert "timestamp" in out


def test_without_qc_statements_is_valid_but_not_qualified(original: bytes) -> None:
    p = pki.build(qc=[])
    out = sig.validate_pades(original, p.sign_pdf(original), _anchors(p))
    assert out["result"] == "PASSED" and out["qualified"] is False
    assert out["qualified_basis"]["qc_compliance"] is False


def test_qc_without_sscd_is_not_qualified(original: bytes) -> None:
    p = pki.build(qc=["0.4.0.1862.1.1"])
    out = sig.validate_pades(original, p.sign_pdf(original), _anchors(p))
    assert out["result"] == "PASSED" and out["qualified"] is False


def test_anchor_not_marked_qualified(good: pki.TestPki, original: bytes) -> None:
    out = sig.validate_pades(original, good.sign_pdf(original), _anchors(good, qualified=False))
    assert out["result"] == "PASSED" and out["qualified"] is False


def test_unknown_anchor_fails(good: pki.TestPki, original: bytes) -> None:
    other = pki.build()
    out = sig.validate_pades(original, good.sign_pdf(original), _anchors(other))
    assert out["result"] == "FAILED" and out["qualified"] is False


def test_revoked_signer_fails(original: bytes) -> None:
    p = pki.build(revoke_signer=True)
    out = sig.validate_pades(original, p.sign_pdf(original), _anchors(p))
    assert out["result"] == "FAILED"
    assert out["checks"]["chain_trusted_and_not_revoked"] is False


def test_signed_copy_of_another_document_fails(good: pki.TestPki, original: bytes) -> None:
    other = _pdf().replace(b"/Title (t)", b"/Title (x)")
    signed = good.sign_pdf(other)
    out = sig.validate_pades(original, signed, _anchors(good))
    assert out["result"] == "FAILED" and out["checks"]["original_preserved"] is False


def test_tampered_signed_document_fails(good: pki.TestPki, original: bytes) -> None:
    signed = bytearray(good.sign_pdf(original))
    signed[len(original) // 2] ^= 0x01  # a byte inside the signed range
    out = sig.validate_pades(original, bytes(signed), _anchors(good))
    assert out["result"] == "FAILED"


def test_unsigned_or_garbage_fails(good: pki.TestPki, original: bytes) -> None:
    assert sig.validate_pades(original, original, _anchors(good))["result"] == "FAILED"
    assert sig.validate_pades(original, b"not a pdf", _anchors(good))["result"] == "FAILED"


# --------------------------------------------------------------------------- callbacks


def test_callback_hmac() -> None:
    body = b'{"event_id":"e1"}'
    now = int(time.time())
    headers = sig.sign_callback(SECRET, body, now)
    sig.verify_callback_hmac(SECRET, headers, body, max_skew=300)
    with pytest.raises(sig.CallbackRejectedError):
        sig.verify_callback_hmac(SECRET, headers, body + b" ", max_skew=300)
    with pytest.raises(sig.CallbackRejectedError):
        sig.verify_callback_hmac(b"x" * 40, headers, body, max_skew=300)
    with pytest.raises(sig.CallbackRejectedError):
        sig.verify_callback_hmac(
            SECRET, sig.sign_callback(SECRET, body, now - 3600), body, max_skew=300
        )
    with pytest.raises(sig.CallbackRejectedError):
        sig.verify_callback_hmac(SECRET, {}, body, max_skew=300)


# --------------------------------------------------------------------------- async flow


@dataclass
class FakeRemoteProvider:
    """Tests only. Behaves like an asynchronous QTSP; claims ``qualified`` in its
    callbacks, which the platform must ignore."""

    pki: pki.TestPki
    anchors_qualified: bool = True
    name: str = "fake_qtsp"
    version: str = "fake/1"
    policy: str = "qes-pades-b-lt"
    legal_effect: str = "unknown_until_validated"
    requests: dict[str, sig.SigningRequest] = field(default_factory=dict)
    completed: dict[str, bytes] = field(default_factory=dict)
    initiated: int = 0

    def initiate(self, request: sig.SigningRequest) -> sig.InitiateResult:
        self.initiated += 1
        ref = f"tx-{request.idempotency_key}"
        self.requests[ref] = request
        return sig.InitiateResult(external_ref=ref, provider_status="PENDING")

    def finish(self, ref: str, *, tamper: bool = False) -> None:
        doc = self.requests[ref].document
        signed = self.pki.sign_pdf(doc)
        self.completed[ref] = signed[:-200] + b"x" * 200 if tamper else signed

    def status(self, external_ref: str) -> sig.StatusResult:
        return sig.StatusResult(state="COMPLETED" if external_ref in self.completed else "PENDING")

    def fetch_signed(self, external_ref: str) -> bytes:
        return self.completed[external_ref]

    def parse_callback(self, headers: dict[str, str], body: bytes) -> sig.CallbackEvent:
        sig.verify_callback_hmac(SECRET, headers, body, max_skew=300)
        data = json.loads(body)
        return sig.CallbackEvent(
            event_id=data["event_id"], external_ref=data["ref"], state=data["state"]
        )

    def validate(self, original: bytes, signed: bytes) -> dict[str, Any]:
        anchors = sig.TrustAnchors.from_json(
            self.pki.anchors_json(qualified=self.anchors_qualified)
        )
        return sig.validate_pades(original, signed, anchors)


class FakeDss:
    """Tests only: stands in for the independent DSS validator (``apps/validator``),
    which needs the EU trusted lists; a test PKI is not on them. The real tool is
    exercised in ``test_signing_flow.py`` (opt-in) and against real documents."""

    def __init__(self) -> None:
        self.indication = "TOTAL_PASSED"
        self.qualification = "QESig"
        self.calls = 0

    def __call__(self, signed: bytes) -> tuple[dict[str, Any], dict[str, bytes]]:
        self.calls += 1
        return (
            {
                "validator": "fake-dss (tests)",
                "indication": self.indication,
                "qualification": self.qualification,
                "document_sha256": hashlib.sha256(signed).hexdigest(),
            },
            {"etsi-validation-report.xml": b"<ValidationReport/>"},
        )


def register_profile(
    rep: Rep,
    privileged: Any,
    user: Any,
    provider: str = "fake_qtsp",
    identifier: str = "PNORO-1900101000000",
) -> Any:
    admin = privileged(rep.e.provider, Role.ORG_ADMIN)
    r = admin.post(
        f"/organizations/{rep.e.provider.id}/signing/profiles",
        json={"user_id": str(user.id), "provider": provider, "certificate_identifier": identifier},
    )
    assert r.status_code == 201, r.text
    return admin


@pytest.fixture
def dss(monkeypatch: pytest.MonkeyPatch) -> FakeDss:
    fake_dss = FakeDss()
    monkeypatch.setattr(wf.independent_validator, "validate", fake_dss)
    return fake_dss


@pytest.fixture
def fake(
    monkeypatch: pytest.MonkeyPatch, good: pki.TestPki, rep: Rep, privileged: Any, dss: FakeDss
) -> FakeRemoteProvider:  # noqa: F811
    provider = FakeRemoteProvider(pki=good)
    monkeypatch.setattr(sig, "get_provider", lambda: provider)
    register_profile(rep, privileged, rep.e.lead.user)
    return provider


def _callback(anon: Any, provider: FakeRemoteProvider, ref: str, event_id: str) -> Any:
    body = json.dumps(
        {"event_id": event_id, "ref": ref, "state": "COMPLETED", "qualified": True}
    ).encode()
    headers = {
        **sig.sign_callback(SECRET, body, int(time.time())),
        "content-type": "application/json",
    }
    # The provider has no user session: an anonymous request.
    return anon.post(
        f"{API}/reports/signature-callbacks/{provider.name}", content=body, headers=headers
    )


def test_async_qualified_flow_and_publication(
    rep: Rep, fake: FakeRemoteProvider, client: Any
) -> None:  # noqa: F811
    rid, v = approved(rep)
    vid = v["id"]
    url = f"{rep.base}/{rid}/versions/{vid}/signature"
    r = rep.e.lead.post(url, json=confirm(rep, rid, vid, idempotency_key="sign-key-0001"))
    assert r.status_code == 200 and r.json()["status"] == "SIGNATURE_PENDING"
    s = r.json()["signatures"][0]
    assert s["status"] == "PENDING" and s["qualified"] is False
    # Idempotent: the same key returns the same request, no second initiation.
    again = rep.e.lead.post(url, json=confirm(rep, rid, vid, idempotency_key="sign-key-0001"))
    assert len(again.json()["signatures"]) == 1 and fake.initiated == 1
    # A second request while one is pending is refused.
    other = rep.e.lead.post(url, json=confirm(rep, rid, vid, idempotency_key="sign-key-0002"))
    assert other.status_code == 409
    # Publication is impossible while pending.
    assert act(rep, rep.e.lead, rid, vid, "publish").status_code == 409

    ref = next(iter(fake.requests))
    # Unauthenticated callback: refused.
    bad = client.post(
        f"{API}/reports/signature-callbacks/{fake.name}",
        content=b"{}",
        headers={"X-CA-Timestamp": str(int(time.time())), "X-CA-Signature": "sha256=00"},
    )
    assert bad.status_code == 401
    # Callback before the provider finished: the platform asks, it is still pending.
    assert _callback(client, fake, ref, "evt-1").status_code == 204
    assert (
        rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}").json()["status"] == "SIGNATURE_PENDING"
    )
    fake.finish(ref)
    assert _callback(client, fake, ref, "evt-2").status_code == 204
    # Replay of an accepted event id: refused.
    assert _callback(client, fake, ref, "evt-2").status_code == 409
    detail = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}").json()
    assert detail["status"] == "SIGNED", detail["signatures"][0]["validation"]
    s = detail["signatures"][0]
    assert s["status"] == "SIGNED" and s["qualified"] is True
    assert s["validation"]["result"] == "PASSED" and s["validation"]["qualified"] is True
    assert s["signed_document_sha256"]
    ver = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}/verify").json()
    assert ver["signature_ok"] is True
    r = act(rep, rep.e.lead, rid, vid, "publish")
    assert r.status_code == 200 and r.json()["status"] == "PUBLISHED"


def test_valid_but_not_qualified_cannot_be_published(
    rep: Rep, fake: FakeRemoteProvider, client: Any
) -> None:  # noqa: F811
    fake.anchors_qualified = False
    rid, v = approved(rep)
    vid = v["id"]
    rep.e.lead.post(f"{rep.base}/{rid}/versions/{vid}/signature", json=confirm(rep, rid, vid))
    ref = next(iter(fake.requests))
    fake.finish(ref)
    assert _callback(client, fake, ref, "evt-nq").status_code == 204
    detail = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}").json()
    # The provider's callback said qualified=true; the platform's validation decides.
    assert detail["status"] == "SIGNED" and detail["signatures"][0]["qualified"] is False
    r = act(rep, rep.e.lead, rid, vid, "publish")
    assert r.status_code == 409 and r.json()["error"]["code"] == "report.publication_policy"


def test_tampered_signed_document_fails_the_signature(
    rep: Rep, fake: FakeRemoteProvider, client: Any
) -> None:  # noqa: F811
    rid, v = approved(rep)
    vid = v["id"]
    rep.e.lead.post(f"{rep.base}/{rid}/versions/{vid}/signature", json=confirm(rep, rid, vid))
    ref = next(iter(fake.requests))
    fake.finish(ref, tamper=True)
    assert _callback(client, fake, ref, "evt-t").status_code == 204
    detail = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}").json()
    assert detail["status"] == "SIGNATURE_FAILED"
    assert detail["signatures"][0]["status"] == "FAILED"
    assert act(rep, rep.e.lead, rid, vid, "publish").status_code == 409


# --------------------------------------------------------------------------- R26


@pytest.mark.parametrize("env", ["development", "staging", "production"])
def test_sandbox_cannot_be_enabled_outside_tests(env: str) -> None:
    with pytest.raises(ValidationError, match="sandbox"):
        Settings(environment=env, report_signature_provider="sandbox")  # type: ignore[arg-type]


def test_sandbox_refused_at_runtime_outside_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "report_signature_provider", "sandbox")
    monkeypatch.setattr(get_settings(), "environment", "production")
    with pytest.raises(sig.SignatureUnavailableError):
        sig.get_provider()
    assert sig.publication_allowed("sandbox", {"result": "PASSED"}, False) is False


def test_no_real_provider_means_signing_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    for value in ("disabled", "remote_qes"):
        monkeypatch.setattr(get_settings(), "report_signature_provider", value)
        with pytest.raises(sig.SignatureUnavailableError):
            sig.get_provider()


def test_publication_policy_needs_qualified_validation() -> None:
    ok = {"result": "PASSED", "qualified": True}
    dss = {"indication": "TOTAL_PASSED", "qualification": "QESig", "document_sha256": "a" * 64}
    assert sig.publication_allowed("x", ok, True, dss, "a" * 64)
    assert not sig.publication_allowed(
        "x", {"result": "PASSED", "qualified": False}, True, dss, "a" * 64
    )
    assert not sig.publication_allowed("x", ok, False, dss, "a" * 64)
    assert not sig.publication_allowed(
        "x", {"result": "FAILED", "qualified": True}, True, dss, "a" * 64
    )
    # Sprint 06.2: the platform's own validation alone is not enough.
    assert not sig.publication_allowed("x", ok, True)
    assert not sig.publication_allowed(
        "x", ok, True, {**dss, "indication": "INDETERMINATE"}, "a" * 64
    )
    assert not sig.publication_allowed(
        "x", ok, True, {**dss, "qualification": "AdESig-QC"}, "a" * 64
    )
    # The independent result must be about exactly the stored signed document.
    assert not sig.publication_allowed("x", ok, True, dss, "b" * 64)
