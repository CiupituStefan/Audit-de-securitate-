"""Sprint 06.2 §2-§3: the signing flow and independent validation.

* Stages REQUESTED -> PROVIDER_AUTHORIZATION -> SIGNATURE_PROCESSING -> SIGNED, driven
  by what the provider reports when asked (never by the callback content).
* The requester confirms the exact document (hash of the approved PDF).
* Signing policy (signer vs approver) and signer profiles: registered by an
  administrator, never by the signer; the certificate identifier must match.
* Independent validation (DSS) is required for a real provider: anything other than
  TOTAL_PASSED fails the signature; qualified needs QESig too.
* Cancellation; database guards on stages, confirmation and profiles.
* The platform's own PAdES validation on the §3 failure cases: expired certificate,
  incomplete chain, untrusted timestamp, content added after signing.
* The real DSS tool (``apps/validator``), when built: a test-PKI signature is not
  trusted (no EU trusted list reaches it) and a modified file fails.
"""

from __future__ import annotations

import io
import os
import shutil
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.rbac import Role
from app.models import AuditEvent, ReportSignature, ReportSignerProfile
from app.services.reports import independent
from app.services.reports import signature as sig
from tests import pki
from tests.test_report_signature_qes import (  # noqa: F401
    FakeDss,
    FakeRemoteProvider,
    _callback,
    _pdf,
    dss,
    fake,
    good,
    original,
    register_profile,
)
from tests.test_reports import (  # noqa: F401
    Rep,
    act,
    approved,
    cloud,
    confirm,
    eng,
    privileged,
    rep,
    sandbox,
)


def _sign_url(rep: Rep, rid: str, vid: str) -> str:
    return f"{rep.base}/{rid}/versions/{vid}/signature"


def _detail(rep: Rep, rid: str, vid: str) -> dict[str, Any]:
    return rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}").json()


# --------------------------------------------------------------------------- flow


def test_stages_follow_the_provider(
    rep: Rep, fake: FakeRemoteProvider, dss: FakeDss, client: Any
) -> None:  # noqa: F811
    rid, v = approved(rep)
    vid = v["id"]
    r = rep.e.lead.post(_sign_url(rep, rid, vid), json=confirm(rep, rid, vid))
    s = r.json()["signatures"][0]
    assert s["stage"] == "PROVIDER_AUTHORIZATION" and s["status"] == "PENDING"
    assert s["confirmed_document_sha256"] == v["artifact_pdf_sha256"]
    assert s["signer_profile_id"] and s["signing_policy"]["signer_rule"] == "ANY_REPORT_MANAGER"
    ref = next(iter(fake.requests))
    # The provider received exactly the approved PDF.
    import hashlib

    assert hashlib.sha256(fake.requests[ref].document).hexdigest() == v["artifact_pdf_sha256"]
    fake.status = lambda external_ref: sig.StatusResult(state="PROCESSING")  # type: ignore[method-assign]
    assert _callback(client, fake, ref, "evt-p").status_code == 204
    assert _detail(rep, rid, vid)["signatures"][0]["stage"] == "SIGNATURE_PROCESSING"
    del fake.status  # back to the class behaviour
    fake.finish(ref)
    assert _callback(client, fake, ref, "evt-c").status_code == 204
    d = _detail(rep, rid, vid)
    s = d["signatures"][0]
    assert d["status"] == "SIGNED" and s["stage"] == "SIGNED" and s["qualified"] is True
    assert s["validation"]["signer_profile_match"] is True
    assert s["independent_validation"]["indication"] == "TOTAL_PASSED"
    assert s["independent_validation"]["stored_reports"]["etsi-validation-report.xml"]["sha256"]
    assert dss.calls == 1
    assert act(rep, rep.e.lead, rid, vid, "publish").json()["status"] == "PUBLISHED"


@pytest.mark.parametrize(
    ("indication", "qualification", "expect_status", "qualified"),
    [
        ("INDETERMINATE", "NA", "SIGNATURE_FAILED", False),
        ("TOTAL_FAILED", "NA", "SIGNATURE_FAILED", False),
        ("TOTAL_PASSED", "AdESig-QC", "SIGNED", False),
    ],
)
def test_independent_validation_decides(
    rep: Rep,
    fake: FakeRemoteProvider,
    dss: FakeDss,
    client: Any,
    indication: str,
    qualification: str,
    expect_status: str,
    qualified: bool,
) -> None:  # noqa: F811
    dss.indication, dss.qualification = indication, qualification
    rid, v = approved(rep)
    vid = v["id"]
    rep.e.lead.post(_sign_url(rep, rid, vid), json=confirm(rep, rid, vid))
    ref = next(iter(fake.requests))
    fake.finish(ref)
    _callback(client, fake, ref, f"evt-{indication}")
    d = _detail(rep, rid, vid)
    assert d["status"] == expect_status
    assert d["signatures"][0]["qualified"] is qualified
    # Never publishable unless DSS says TOTAL_PASSED and QESig.
    assert act(rep, rep.e.lead, rid, vid, "publish").status_code == 409


def test_document_must_be_confirmed(rep: Rep, fake: FakeRemoteProvider) -> None:  # noqa: F811
    rid, v = approved(rep)
    url = _sign_url(rep, rid, v["id"])
    assert rep.e.lead.post(url, json={}).status_code == 422
    r = rep.e.lead.post(url, json={"document_sha256": "0" * 64})
    assert r.status_code == 422 and r.json()["error"]["code"] == "report.document_not_confirmed"
    assert _detail(rep, rid, v["id"])["status"] == "APPROVED"
    assert fake.initiated == 0


def test_signer_profile_required_and_identity_checked(
    rep: Rep, fake: FakeRemoteProvider, dss: FakeDss, client: Any, privileged: Any
) -> None:  # noqa: F811
    rid, v = approved(rep)
    vid = v["id"]
    # The reviewer has no signer profile for this provider.
    other = rep.reviewer
    r = other.post(_sign_url(rep, rid, vid), json=confirm(rep, rid, vid))
    assert r.status_code in (403, 409)
    # A profile whose identifier differs from the certificate's: the signature fails.
    admin = privileged(rep.e.provider, Role.ORG_ADMIN)
    profiles = admin.get(f"/organizations/{rep.e.provider.id}/signing/profiles").json()
    lead_profile = next(p for p in profiles if p["user_id"] == str(rep.e.lead.user.id))
    assert lead_profile["identifier_hint"] == "…0000"
    admin.post(f"/organizations/{rep.e.provider.id}/signing/profiles/{lead_profile['id']}/revoke")
    register_profile(rep, privileged, rep.e.lead.user, identifier="PNORO-2990101999999")
    rep.e.lead.post(_sign_url(rep, rid, vid), json=confirm(rep, rid, vid))
    ref = next(iter(fake.requests))
    fake.finish(ref)
    _callback(client, fake, ref, "evt-mismatch")
    d = _detail(rep, rid, vid)
    assert d["status"] == "SIGNATURE_FAILED"
    assert d["signatures"][0]["error_code"] == "signer_mismatch"
    assert dss.calls == 0  # not even sent for independent validation


def test_signer_policy(rep: Rep, fake: FakeRemoteProvider, privileged: Any) -> None:  # noqa: F811
    admin = privileged(rep.e.provider, Role.ORG_ADMIN)
    url = f"/organizations/{rep.e.provider.id}/signing/policy"
    assert admin.get(url).json()["source"] == "default"
    # Only an organisation administrator changes the policy.
    assert (
        rep.e.lead.client.put(
            f"/api/v1{url}", json={"signer_rule": "APPROVER"}, headers=rep.e.lead.headers()
        ).status_code
        == 403
    )
    r = admin.client.put(
        f"/api/v1{url}",
        json={"signer_rule": "APPROVER", "require_signer_profile": True},
        headers=admin.headers(),
    )
    assert r.status_code == 200 and r.json()["signer_rule"] == "APPROVER"
    rid, v = approved(rep)
    # The lead did not approve this version: refused, audited.
    r = rep.e.lead.post(_sign_url(rep, rid, v["id"]), json=confirm(rep, rid, v["id"]))
    assert r.status_code == 403 and r.json()["error"]["code"] == "report.signer_policy"
    assert _detail(rep, rid, v["id"])["status"] == "APPROVED"


def test_profiles_are_administered_not_self_registered(
    rep: Rep, privileged: Any, db: Session
) -> None:  # noqa: F811
    admin = privileged(rep.e.provider, Role.ORG_ADMIN)
    base = f"/organizations/{rep.e.provider.id}/signing/profiles"
    body = {
        "user_id": str(admin.user.id),
        "provider": "x_qtsp",
        "certificate_identifier": "PNORO-1",
    }
    r = admin.post(base, json=body)
    assert r.status_code == 403 and r.json()["error"]["code"] == "signing.self_registration"
    # A lead auditor cannot register anyone (org:manage).
    body["user_id"] = str(rep.reviewer.user.id)
    assert rep.e.lead.post(base, json=body).status_code == 403
    created = admin.post(base, json=body)
    assert created.status_code == 201
    assert admin.post(base, json=body).status_code == 409  # one active profile
    pid = created.json()["id"]
    row = db.get(ReportSignerProfile, pid)
    assert row is not None and row.identifier_sha256 == sig.identifier_sha256("PNORO-1")
    assert "PNORO" not in row.identifier_hint
    assert admin.post(f"{base}/{pid}/revoke").status_code == 200
    assert admin.post(f"{base}/{pid}/revoke").status_code == 409
    for sql in (
        "DELETE FROM report_signer_profiles WHERE id = :id",
        "UPDATE report_signer_profiles SET identifier_sha256 = repeat('0', 64) WHERE id = :id",
        "UPDATE report_signer_profiles SET revoked_at = NULL WHERE id = :id",
    ):
        with pytest.raises(Exception, match=r"only revoked|permission denied"), db.begin_nested():
            db.execute(text(sql), {"id": pid})
    db.flush()
    actions = set(db.scalars(select(AuditEvent.action)).all())
    assert {"signing.profile_create", "signing.profile_revoke"} <= actions


def test_cancel_then_sign_again(
    rep: Rep, fake: FakeRemoteProvider, dss: FakeDss, client: Any, db: Session
) -> None:  # noqa: F811
    rid, v = approved(rep)
    vid = v["id"]
    rep.e.lead.post(_sign_url(rep, rid, vid), json=confirm(rep, rid, vid))
    r = rep.e.lead.post(f"{_sign_url(rep, rid, vid)}/cancel")
    assert r.status_code == 200 and r.json()["status"] == "SIGNATURE_FAILED"
    s = r.json()["signatures"][0]
    assert s["stage"] == "CANCELLED" and s["cancelled_by_user_id"] == str(rep.e.lead.user.id)
    assert rep.e.lead.post(f"{_sign_url(rep, rid, vid)}/cancel").status_code == 409
    # A late callback for the cancelled request changes nothing.
    ref = next(iter(fake.requests))
    fake.finish(ref)
    _callback(client, fake, ref, "evt-late")
    assert _detail(rep, rid, vid)["status"] == "SIGNATURE_FAILED"
    # A new request is possible.
    r = rep.e.lead.post(_sign_url(rep, rid, vid), json=confirm(rep, rid, vid))
    assert r.json()["status"] == "SIGNATURE_PENDING"
    db.flush()
    assert db.scalar(select(AuditEvent).where(AuditEvent.action == "report.signature_cancel"))


def test_provider_side_cancellation(rep: Rep, fake: FakeRemoteProvider, client: Any) -> None:  # noqa: F811
    rid, v = approved(rep)
    vid = v["id"]
    rep.e.lead.post(_sign_url(rep, rid, vid), json=confirm(rep, rid, vid))
    ref = next(iter(fake.requests))
    fake.status = lambda external_ref: sig.StatusResult(state="CANCELLED")  # type: ignore[method-assign]
    _callback(client, fake, ref, "evt-declined")
    s = _detail(rep, rid, vid)["signatures"][0]
    assert s["stage"] == "CANCELLED" and s["error_code"] == "cancelled_at_provider"


def test_database_guards_on_stages_and_requests(
    rep: Rep, fake: FakeRemoteProvider, db: Session
) -> None:  # noqa: F811
    rid, v = approved(rep)
    vid = v["id"]
    rep.e.lead.post(_sign_url(rep, rid, vid), json=confirm(rep, rid, vid))
    row = db.scalar(select(ReportSignature).where(ReportSignature.version_id == vid))
    assert row is not None and row.stage == "PROVIDER_AUTHORIZATION"
    for sql in (
        "UPDATE report_signatures SET stage = 'REQUESTED' WHERE id = :id",
        "UPDATE report_signatures SET confirmed_document_sha256 = repeat('0', 64) WHERE id = :id",
        # A real provider's signature cannot be completed without independent validation.
        "UPDATE report_signatures SET status = 'SIGNED', stage = 'SIGNED', signature = 's', "
        'completed_at = now(), validated_at = now(), validation = \'{"result": "PASSED"}\' '
        "WHERE id = :id",
    ):
        with (
            pytest.raises(Exception, match=r"forward|immutable|independent|permission denied"),
            db.begin_nested(),
        ):
            db.execute(text(sql), {"id": row.id})


def test_sandbox_needs_confirmation_and_records_the_policy(rep: Rep, sandbox: Any) -> None:  # noqa: F811
    rid, v = approved(rep)
    r = rep.e.lead.post(_sign_url(rep, rid, v["id"]), json=confirm(rep, rid, v["id"]))
    s = r.json()["signatures"][0]
    assert s["stage"] == "SIGNED" and s["independent_validation"] == {}
    assert s["signer_profile_id"] is None  # the sandbox is for tests only (R26)


# --------------------------------------------------------------------------- PAdES cases


def _anchors(p: pki.TestPki) -> sig.TrustAnchors:
    return sig.TrustAnchors.from_json(p.anchors_json())


def test_expired_signer_certificate_fails(original: bytes) -> None:  # noqa: F811
    p = pki.build(expired_signer=True)
    out = sig.validate_pades(original, p.sign_pdf(original), _anchors(p))
    assert out["result"] == "FAILED" and out["qualified"] is False


def test_incomplete_chain_fails(original: bytes) -> None:  # noqa: F811
    p = pki.build(intermediate=True, ship_intermediate=False)
    out = sig.validate_pades(original, p.sign_pdf(original), _anchors(p))
    assert out["result"] == "FAILED"
    assert out.get("checks", {}).get("chain_trusted_and_not_revoked") is not True


def test_untrusted_timestamp_fails(original: bytes) -> None:  # noqa: F811
    p = pki.build(untrusted_tsa=True)
    out = sig.validate_pades(original, p.sign_pdf(original), _anchors(p))
    assert out["result"] == "FAILED"
    assert out.get("checks", {}).get("timestamp_trusted") is not True


def test_signature_covering_only_an_earlier_revision_fails(
    good: pki.TestPki,
    original: bytes,  # noqa: F811
) -> None:
    from pyhanko.pdf_utils import generic
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter

    signed = good.sign_pdf(original)
    assert sig.validate_pades(original, signed, _anchors(good))["result"] == "PASSED"
    w = IncrementalPdfFileWriter(io.BytesIO(signed))
    w.root["/Lang"] = generic.TextStringObject("en")  # content changed after signing
    w.update_root()
    out_buf = io.BytesIO()
    w.write(out_buf)
    out = sig.validate_pades(original, out_buf.getvalue(), _anchors(good))
    assert out["result"] == "FAILED"
    assert out["checks"]["covers_whole_file"] is False


def test_signer_identifier_is_hashed_and_compared(good: pki.TestPki, original: bytes) -> None:  # noqa: F811
    signed = good.sign_pdf(original)
    ok = sig.validate_pades(
        original,
        signed,
        _anchors(good),
        expected_identifier_sha256=sig.identifier_sha256("pnoro-1900101000000 "),
    )
    assert ok["result"] == "PASSED" and ok["checks"]["signer_identity"] is True
    assert "1900101000000" not in str(ok["signer"])
    bad = sig.validate_pades(
        original,
        signed,
        _anchors(good),
        expected_identifier_sha256=sig.identifier_sha256("PNORO-2"),
    )
    assert bad["result"] == "FAILED" and bad["checks"]["signer_identity"] is False


# --------------------------------------------------------------------------- real DSS

JAR = os.environ.get("CA_TEST_DSS_VALIDATOR", "")
needs_dss = pytest.mark.skipif(
    not (JAR and shutil.which(JAR.split()[0])),
    reason="set CA_TEST_DSS_VALIDATOR to the built apps/validator command (needs the network "
    "or a warm trusted-list cache)",
)


@needs_dss
def test_real_dss_does_not_trust_a_test_pki(
    good: pki.TestPki,
    original: bytes,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,  # noqa: F811
) -> None:
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "report_dss_validator_cmd", JAR)
    monkeypatch.setattr(
        get_settings(), "report_dss_cache_dir", os.environ.get("CA_TEST_DSS_CACHE", str(tmp_path))
    )
    signed = good.sign_pdf(original)
    run = independent.run_dss(
        signed, refresh=os.environ.get("CA_TEST_DSS_REFRESH", "online"), territories="RO"
    )
    summary = independent.summarise(run["result"], __import__("hashlib").sha256(signed).hexdigest())
    assert summary["indication"] != "TOTAL_PASSED"
    assert summary["qualification"] != "QESig"
    assert "etsi-validation-report.xml" in run["reports"]
    tampered = signed[:-300] + b"0" * 300
    run2 = independent.run_dss(tampered, refresh="offline", territories="RO")
    s2 = independent.summarise(run2["result"], __import__("hashlib").sha256(tampered).hexdigest())
    assert s2["indication"] != "TOTAL_PASSED"


def test_validator_unavailable_is_never_a_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "report_independent_validator", "dss")
    monkeypatch.setattr(get_settings(), "report_dss_validator_cmd", "/nonexistent/validator")
    summary, reports = independent.validate(b"%PDF-1.7 test")
    assert summary["indication"] == "INDETERMINATE"
    assert summary["subindication"] == "VALIDATOR_UNAVAILABLE" and reports == {}


def test_summary_requires_exactly_these_bytes_and_one_signature() -> None:
    result = {
        "document_sha256": "a" * 64,
        "signatures": [{"indication": "TOTAL_PASSED", "qualification": "QESig"}],
    }
    assert independent.summarise(result, "a" * 64)["indication"] == "TOTAL_PASSED"
    assert independent.summarise(result, "b" * 64)["indication"] == "TOTAL_FAILED"
    two = dict(result, signatures=result["signatures"] * 2)
    assert independent.summarise(two, "a" * 64)["indication"] == "INDETERMINATE"


# --------------------------------------------------------------------------- resilience


def _raise(exc: Exception) -> Any:
    def _f(*_a: Any, **_k: Any) -> Any:
        raise exc

    return _f


def test_provider_outage_during_callback_keeps_the_request_pending(
    rep: Rep,
    fake: FakeRemoteProvider,
    dss: FakeDss,
    client: Any,
    db: Session,  # noqa: F811
) -> None:
    rid, v = approved(rep)
    vid = v["id"]
    rep.e.lead.post(_sign_url(rep, rid, vid), json=confirm(rep, rid, vid))
    ref = next(iter(fake.requests))
    fake.status = _raise(sig.ProviderUnavailableError("connect timeout"))  # type: ignore[method-assign]
    r = _callback(client, fake, ref, "evt-outage")
    assert r.status_code == 503
    assert r.json()["error"]["code"] == "report.signature_provider_unavailable"
    d = _detail(rep, rid, vid)
    assert d["status"] == "SIGNATURE_PENDING"
    db.flush()
    ev = db.scalar(select(AuditEvent).where(AuditEvent.action == "report.signature_provider_error"))
    assert ev is not None and ev.details["kind"] == "provider_unavailable"
    # The provider is back: the next poll completes the signature.
    del fake.status
    fake.finish(ref)
    from app.services.reports import workflow as wf_mod

    row = db.scalar(select(ReportSignature).where(ReportSignature.version_id == vid))
    assert row is not None
    assert wf_mod.poll_signature(db, row) == "refreshed"
    assert _detail(rep, rid, vid)["status"] == "SIGNED"


def test_expired_credentials_are_alerted_and_nothing_is_signed(
    rep: Rep,
    fake: FakeRemoteProvider,
    db: Session,
    monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    from app.services.reports import workflow as wf_mod

    rid, v = approved(rep)
    vid = v["id"]
    rep.e.lead.post(_sign_url(rep, rid, vid), json=confirm(rep, rid, vid))
    fake.status = _raise(sig.ProviderAuthError("401 client certificate expired"))  # type: ignore[method-assign]
    seen: list[str] = []
    monkeypatch.setattr(wf_mod.logger, "critical", lambda msg, *a: seen.append(msg % a))
    row = db.scalar(select(ReportSignature).where(ReportSignature.version_id == vid))
    assert row is not None
    assert wf_mod.poll_signature(db, row) == "provider_auth_error"
    assert seen and "provider_auth_error" in seen[0]
    assert _detail(rep, rid, vid)["status"] == "SIGNATURE_PENDING"


def test_maintenance_polls_lost_callbacks_and_expires_old_requests(
    rep: Rep,
    fake: FakeRemoteProvider,
    dss: FakeDss,
    db: Session,  # noqa: F811
) -> None:
    from datetime import timedelta

    from app.db.base import utcnow
    from app.services.reports import workflow as wf_mod

    rid, v = approved(rep)
    vid = v["id"]
    rep.e.lead.post(_sign_url(rep, rid, vid), json=confirm(rep, rid, vid))
    ref = next(iter(fake.requests))
    fake.finish(ref)  # signed at the provider, but the callback never arrives
    out = wf_mod.signature_maintenance(db, now=utcnow() + timedelta(minutes=10))
    assert out["polled"] == 1
    assert _detail(rep, rid, vid)["status"] == "SIGNED"
    # A second request that the signer never authorises expires after the timeout.
    rid2, v2 = approved(rep)
    vid2 = v2["id"]
    rep.e.lead.post(_sign_url(rep, rid2, vid2), json=confirm(rep, rid2, vid2))
    out = wf_mod.signature_maintenance(db, now=utcnow() + timedelta(hours=73))
    assert out["expired"] == 1
    d = _detail(rep, rid2, vid2)
    assert d["status"] == "SIGNATURE_FAILED"
    assert d["signatures"][0]["error_code"] == "expired_pending"
