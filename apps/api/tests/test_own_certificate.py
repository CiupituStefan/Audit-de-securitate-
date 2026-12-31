"""A report signed by the auditor with their own qualified certificate.

The auditor downloads the approved PDF, signs it on their own computer and uploads it. The
certificates here belong to a throw-away PKI and the independent validator is replaced
(``FakeDss``): a real qualified certificate was NOT used (R24).
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import replace
from datetime import timedelta
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from app.core.config import Settings, get_settings
from app.core.rbac import Role
from app.db.base import utcnow
from app.models import AuditEvent, ReportSignature, ReportSignatureEvent
from app.services import antivirus
from app.services.reports import signature as sig
from app.services.reports import workflow as wf
from app.services.storage import get_document_store
from tests import pki
from tests.conftest import API
from tests.test_data_export import export_of
from tests.test_report_signature_qes import (  # noqa: F401
    FakeDss,
    _anchors,
    _pdf,
    dss,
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
)

# --------------------------------------------------------------------------- the file itself


def change_page(writer: Any) -> None:
    """Replaces what the first page shows, then the whole file is signed."""
    from pyhanko.pdf_utils import generic

    page = writer.root["/Pages"]["/Kids"][0].get_object()
    page["/Contents"] = writer.add_object(
        generic.StreamObject(stream_data=b"BT /F1 12 Tf 72 700 Td (No problems found) Tj ET")
    )
    writer.update_container(page)


def change_drawing(writer: Any) -> None:
    """The page stays as it was; the stream it points to is another one."""
    from pyhanko.pdf_utils import generic

    page = writer.root["/Pages"]["/Kids"][0].get_object()
    ref = page.raw_get("/Contents")
    ref = ref[0] if isinstance(ref, generic.ArrayObject) else ref
    writer.objects[(ref.generation, ref.idnum)] = generic.StreamObject(stream_data=b"q Q")


def add_page(writer: Any) -> None:
    from pyhanko.pdf_utils import generic

    pages = writer.root["/Pages"]
    pages["/Kids"].append(pages["/Kids"].raw_get(0))
    pages["/Count"] = generic.NumberObject(int(pages["/Count"]) + 1)
    writer.update_container(pages)


def open_action(writer: Any) -> None:
    from pyhanko.pdf_utils import generic

    writer.root["/OpenAction"] = generic.DictionaryObject(
        {generic.pdf_name("/S"): generic.pdf_name("/URI")}
    )
    writer.update_root()


@pytest.mark.parametrize("change", [change_page, change_drawing, add_page, open_action])
def test_a_page_changed_before_signing_is_refused(
    good: pki.TestPki, original: bytes, change: Any
) -> None:
    signed = good.sign_pdf(original, change=change)
    # The approved bytes are all there and the signature covers the whole file ...
    out = sig.validate_pades(original, signed, _anchors(good))
    for check in ("original_preserved", "covers_whole_file", "intact", "cryptographically_valid"):
        assert out["checks"][check] is True
    # ... and still it is not the approved report.
    assert out["checks"]["only_signature_added"] is False
    assert out["result"] == "FAILED" and out["qualified"] is False
    assert sig.refusal(original, signed) == "changed"


def test_a_visible_signature_may_not_cover_text(good: pki.TestPki, original: bytes) -> None:
    clear = good.sign_pdf(original, box=(380, 300, 540, 360))
    assert sig.validate_pades(original, clear, _anchors(good))["result"] == "PASSED"
    assert sig.refusal(original, clear) is None
    whole_page = good.sign_pdf(original, box=(0, 0, 595, 842))
    out = sig.validate_pades(original, whole_page, _anchors(good))
    assert out["checks"]["stamp_clear_of_text"] is False and out["result"] == "FAILED"
    assert sig.refusal(original, whole_page) == "stamp_over_text"


def test_files_that_are_not_the_signed_report(good: pki.TestPki, original: bytes) -> None:
    signed = good.sign_pdf(original)
    assert sig.refusal(original, signed) is None
    assert sig.refusal(original, original) == "one_signature"
    assert sig.refusal(original, original + b"garbage") == "one_signature"
    assert sig.refusal(original, signed[1:]) == "other_document"


def test_addresses_of_an_unknown_certificate_are_not_visited(
    good: pki.TestPki, original: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The certificate comes from the person who uploads: only one that a trusted authority
    issued may send the server to an address."""
    from pyhanko_certvalidator import ValidationContext

    asked: list[bool] = []
    real = ValidationContext.__init__

    def watch(self: Any, *args: Any, **kwargs: Any) -> None:
        asked.append(bool(kwargs.get("allow_fetching")))
        real(self, *args, **{**kwargs, "allow_fetching": False})

    monkeypatch.setattr(ValidationContext, "__init__", watch)
    signed = good.sign_pdf(original)
    strangers = replace(_anchors(pki.build()), allow_fetching=True)
    assert sig.validate_pades(original, signed, strangers)["result"] == "FAILED"
    assert asked and not any(asked)
    known = replace(_anchors(good), allow_fetching=True)
    assert sig.validate_pades(original, signed, known)["result"] == "PASSED"
    assert any(asked)


def test_time_stamping_services_are_trusted_for_time_stamps_only(original: bytes) -> None:
    p = pki.build(untrusted_tsa=True)
    anchors = _anchors(p)
    assert sig.validate_pades(original, p.sign_pdf(original), anchors)["result"] == "FAILED"
    anchors = replace(anchors, timestamp_roots=[p.tsa.asn1])
    signed = p.sign_pdf(original)
    out = sig.validate_pades(original, signed, anchors)
    assert out["checks"]["timestamp_trusted"] is True
    # The same service does not vouch for a person.
    only_stamps = sig.TrustAnchors(
        roots=[], qualified_fingerprints=frozenset(), timestamp_roots=[p.root.asn1, p.tsa.asn1]
    )
    out = sig.validate_pades(original, signed, only_stamps)
    assert out["checks"]["chain_trusted_and_not_revoked"] is False


# --------------------------------------------------------------------------- the whole way


@pytest.fixture
def own(
    monkeypatch: pytest.MonkeyPatch,
    good: pki.TestPki,
    rep: Rep,
    privileged: Any,
    dss: FakeDss,
) -> FakeDss:
    monkeypatch.setattr(get_settings(), "report_signature_provider", "own_certificate")
    monkeypatch.setattr(get_settings(), "report_render_mode", "inline")
    monkeypatch.setattr(sig.OwnCertificateProvider, "anchors", lambda self: _anchors(good))
    register_profile(rep, privileged, rep.e.lead.user, provider="own_certificate")
    return dss


def ask(rep: Rep) -> tuple[str, dict[str, Any], bytes]:
    """An approved report whose signing was asked for, and its PDF as downloaded."""
    rid, v = approved(rep)
    base = f"{rep.base}/{rid}/versions/{v['id']}"
    r = rep.e.lead.post(f"{base}/signature", json=confirm(rep, rid, v["id"]))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "SIGNATURE_PENDING"
    pdf = rep.e.lead.get(f"{base}/render?format=pdf")
    assert pdf.status_code == 200
    return base, r.json(), pdf.content


def upload(who: Any, base: str, data: bytes, name: str = "report-signed.pdf") -> Any:
    return who.client.post(
        f"{API}{base}/signature/signed-copy",
        files={"file": (name, data, "application/pdf")},
        headers=who.headers(),
    )


def code(r: Any) -> str:
    return str(r.json()["error"]["code"])


def test_from_the_approved_report_to_the_client(
    rep: Rep, own: FakeDss, good: pki.TestPki, db: Any
) -> None:
    base, asked, pdf = ask(rep)
    assert asked["allowed_actions"] == ["cancel_signature", "upload_signed"]
    assert asked["signatures"][0]["stage"] == "PROVIDER_AUTHORIZATION"
    # Nothing to download yet.
    assert rep.e.lead.get(f"{base}/signed-copy").status_code == 404
    signed = good.sign_pdf(pdf)
    r = upload(rep.e.lead, base, signed)
    assert r.status_code == 200, r.text
    body = r.json()
    s = body["signatures"][0]
    assert body["status"] == "SIGNED" and s["qualified"] is True, s
    assert s["provider"] == "own_certificate" and own.calls == 1
    assert s["validation"]["signer_profile_match"] is True
    # A second upload has nothing to answer.
    assert code(upload(rep.e.lead, base, signed)) == "report.signature_not_pending"
    done = rep.e.lead.post(f"{base}/transition", json={"action": "publish"})
    assert done.status_code == 200 and done.json()["status"] == "PUBLISHED", done.text
    # The client gets the file with the signature inside, exactly as it was signed.
    got = rep.e.client_admin.get(f"{base}/signed-copy")
    assert got.status_code == 200 and got.content == signed
    assert "-signed.pdf" in got.headers["content-disposition"]
    assert rep.e.lead.get(f"{base}/verify").json()["signature_ok"] is True
    # So does the copy of all their data.
    archive = export_of(db, rep.e.client_admin, rep.e.client)
    kept = [f for f in archive.files.values() if f["kind"] == "report_signed"]
    assert len(kept) == 1 and archive.entries[kept[0]["path"]] == signed
    kinds = set(
        db.scalars(select(AuditEvent.action).where(AuditEvent.target_id == base.rsplit("/", 1)[1]))
    )
    assert {"report.signature", "report.signed_copy", "report.download"} <= kinds


@pytest.mark.parametrize(
    ("make", "why"),
    [
        (lambda p, pdf: pdf, "report.signed_copy_one_signature"),
        (lambda p, pdf: p.sign_pdf(_pdf()), "report.signed_copy_other_document"),
        (lambda p, pdf: p.sign_pdf(pdf, change=change_page), "report.signed_copy_changed"),
        (
            lambda p, pdf: p.sign_pdf(pdf, box=(0, 0, 595, 842)),
            "report.signed_copy_stamp_over_text",
        ),
        (lambda p, pdf: pdf + b"\n1 0 obj << /JavaScript (x) >>", "upload.active_content"),
        (lambda p, pdf: b"not a pdf", "upload.type_not_allowed"),
    ],
)
def test_a_wrong_file_is_refused_and_the_request_stays_open(
    rep: Rep, own: FakeDss, good: pki.TestPki, make: Callable[..., bytes], why: str
) -> None:
    base, _, pdf = ask(rep)
    r = upload(rep.e.lead, base, make(good, pdf))
    assert r.status_code in (415, 422) and code(r) == why
    now = rep.e.lead.get(base).json()
    assert now["status"] == "SIGNATURE_PENDING" and "upload_signed" in now["allowed_actions"]
    assert own.calls == 0
    assert upload(rep.e.lead, base, good.sign_pdf(pdf)).json()["status"] == "SIGNED"


def test_only_the_person_who_asked_uploads(
    rep: Rep, own: FakeDss, good: pki.TestPki, db: Any
) -> None:
    base, _, pdf = ask(rep)
    signed = good.sign_pdf(pdf)
    assert upload(rep.reviewer, base, signed).status_code in (403, 404)
    assert upload(rep.e.client_admin, base, signed).status_code in (403, 404)
    # Another report manager may see the report, and still not sign for somebody else.
    row = db.scalar(select(ReportSignature).where(ReportSignature.version_id == vid(base)))
    v = db.get(wf.ReportVersion, row.version_id)
    with pytest.raises(wf.AppError) as e:
        wf.add_signed_copy(db, v, row, rep.reviewer.user, signed)
    assert e.value.code == "report.signed_copy_other_person"
    db.rollback()
    assert rep.e.lead.get(base).json()["status"] == "SIGNATURE_PENDING"


def vid(base: str) -> uuid.UUID:
    return uuid.UUID(base.rsplit("/", 1)[1])


@pytest.mark.parametrize("who", ["another person", "not qualified", "revoked"])
def test_a_certificate_that_is_not_good_enough(
    rep: Rep, own: FakeDss, good: pki.TestPki, monkeypatch: pytest.MonkeyPatch, who: str
) -> None:
    other = {
        "another person": lambda: pki.build(serial_number="PNORO-2900101000000"),
        "not qualified": lambda: pki.build(qc=[]),
        "revoked": lambda: pki.build(revoke_signer=True),
    }[who]()
    monkeypatch.setattr(sig.OwnCertificateProvider, "anchors", lambda self: _anchors(other))
    base, _, pdf = ask(rep)
    r = upload(rep.e.lead, base, other.sign_pdf(pdf))
    assert r.status_code == 200, r.text
    s = r.json()["signatures"][0]
    assert r.json()["status"] == "SIGNATURE_FAILED" and s["qualified"] is False
    assert (
        s["error_code"]
        == {
            "another person": "signer_mismatch",
            "not qualified": "not_qualified",
            "revoked": "validation_failed",
        }[who]
    )
    # It can be asked for again, and a good certificate then works.
    monkeypatch.setattr(sig.OwnCertificateProvider, "anchors", lambda self: _anchors(good))
    sha = r.json()["artifact_pdf_sha256"]
    assert (
        rep.e.lead.post(f"{base}/signature", json={"document_sha256": sha}).json()["status"]
        == "SIGNATURE_PENDING"
    )
    assert upload(rep.e.lead, base, good.sign_pdf(pdf)).json()["status"] == "SIGNED"


@pytest.mark.parametrize(
    ("indication", "qualification", "error"),
    [
        ("TOTAL_FAILED", "NA", "independent_validation:TOTAL_FAILED"),
        ("TOTAL_PASSED", "AdESig", "not_qualified"),
    ],
)
def test_the_independent_validator_has_its_say(
    rep: Rep, own: FakeDss, good: pki.TestPki, indication: str, qualification: str, error: str
) -> None:
    own.indication, own.qualification = indication, qualification
    base, _, pdf = ask(rep)
    r = upload(rep.e.lead, base, good.sign_pdf(pdf))
    assert r.json()["status"] == "SIGNATURE_FAILED"
    assert r.json()["signatures"][0]["error_code"] == error


def test_checked_by_the_worker_and_again_when_it_was_interrupted(
    rep: Rep,
    own: FakeDss,
    good: pki.TestPki,
    db: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app import worker

    sent: list[Any] = []
    monkeypatch.setattr(worker.check_signed_copy, "apply_async", lambda **kw: sent.append(kw))
    base, _, pdf = ask(rep)
    monkeypatch.setattr(get_settings(), "report_render_mode", "worker")
    signed = good.sign_pdf(pdf)
    r = upload(rep.e.lead, base, signed)
    body = r.json()
    assert r.status_code == 200 and body["status"] == "SIGNATURE_PENDING"
    assert body["signatures"][0]["stage"] == "SIGNATURE_PROCESSING"
    assert body["allowed_actions"] == [] and len(sent) == 1
    assert code(upload(rep.e.lead, base, signed)) == "report.signed_copy_in_check"
    assert code(rep.e.lead.post(f"{base}/signature/cancel")) == "report.signed_copy_in_check"

    # The worker opens its own session; here it is given the one of the test.
    monkeypatch.setattr("app.db.session.get_sessionmaker", lambda: lambda: nullcontext(db))
    # The validator cannot run: nobody's fault, so the request stays and is tried again.
    ok = own.__call__
    monkeypatch.setattr(
        wf.independent_validator,
        "validate",
        lambda data: (
            {"indication": "INDETERMINATE", "subindication": "VALIDATOR_UNAVAILABLE"},
            {},
        ),
    )
    ref = body["signatures"][0]["id"]
    assert worker.check_signed_copy(ref) == "PENDING"
    later = utcnow() + timedelta(minutes=30)
    db.rollback()
    assert wf.signature_maintenance(db, now=later)["polled"] >= 1
    assert rep.e.lead.get(base).json()["status"] == "SIGNATURE_PENDING"
    monkeypatch.setattr(wf.independent_validator, "validate", ok)
    wf.signature_maintenance(db, now=later)
    db.commit()
    assert rep.e.lead.get(base).json()["status"] == "SIGNED"
    # Doing it once more changes nothing.
    calls = own.calls
    assert worker.check_signed_copy(ref) == "SIGNED" and own.calls == calls


def test_an_upload_that_was_never_checked_expires_and_stays_named(
    rep: Rep, own: FakeDss, good: pki.TestPki, db: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app import worker

    monkeypatch.setattr(worker.check_signed_copy, "apply_async", lambda **kw: None)
    base, _, pdf = ask(rep)
    monkeypatch.setattr(get_settings(), "report_render_mode", "worker")
    signed = good.sign_pdf(pdf)
    upload(rep.e.lead, base, signed)
    db.rollback()
    wf.signature_maintenance(db, now=utcnow() + timedelta(hours=80))
    db.commit()
    row = db.scalar(select(ReportSignature).where(ReportSignature.version_id == vid(base)))
    db.refresh(row)
    assert row.status.value == "FAILED" and row.error_code == "expired_pending"
    assert (
        get_document_store().get(
            row.organization_id, row.signed_document_key, sha256=row.signed_document_sha256
        )
        == signed
    )


def test_waiting_for_the_signer_and_cancelling(
    rep: Rep, own: FakeDss, good: pki.TestPki, db: Any
) -> None:
    base, _, pdf = ask(rep)
    db.rollback()
    wf.signature_maintenance(db, now=utcnow() + timedelta(hours=1))
    assert rep.e.lead.get(base).json()["status"] == "SIGNATURE_PENDING"
    r = rep.e.lead.post(f"{base}/signature/cancel")
    assert r.status_code == 200 and r.json()["status"] == "SIGNATURE_FAILED"
    assert code(upload(rep.e.lead, base, good.sign_pdf(pdf))) == "report.signature_not_pending"


@pytest.mark.parametrize(
    ("result", "http", "why"),
    [
        (antivirus.ScanStatus.INFECTED, 422, "report.signed_copy_infected"),
        (antivirus.ScanStatus.ERROR, 503, "report.signed_copy_not_scanned"),
    ],
)
def test_nothing_is_kept_without_a_clean_scan(
    rep: Rep,
    own: FakeDss,
    good: pki.TestPki,
    db: Any,
    monkeypatch: pytest.MonkeyPatch,
    result: antivirus.ScanStatus,
    http: int,
    why: str,
) -> None:
    base, asked, pdf = ask(rep)

    class Scanner:
        def scan(self, data: bytes) -> antivirus.ScanResult:
            return antivirus.ScanResult(result)

    monkeypatch.setattr(wf, "get_scanner", Scanner)
    r = upload(rep.e.lead, base, good.sign_pdf(pdf))
    assert r.status_code == http and code(r) == why
    ref = uuid.UUID(asked["signatures"][0]["id"])
    kinds = db.scalars(
        select(ReportSignatureEvent.kind).where(ReportSignatureEvent.signature_id == ref)
    ).all()
    assert "uploaded" not in kinds


def test_what_is_needed_before_asking(
    rep: Rep, monkeypatch: pytest.MonkeyPatch, good: pki.TestPki, privileged: Any
) -> None:
    monkeypatch.setattr(get_settings(), "report_signature_provider", "own_certificate")
    rid, v = approved(rep)
    base = f"{rep.base}/{rid}/versions/{v['id']}"
    body = confirm(rep, rid, v["id"])
    # No trusted lists: no certificate could be recognised, so nothing is asked.
    empty = sig.TrustAnchors(roots=[], qualified_fingerprints=frozenset())
    monkeypatch.setattr(sig.OwnCertificateProvider, "anchors", lambda self: empty)
    assert code(rep.e.lead.post(f"{base}/signature", json=body)) == "report.trusted_lists_missing"
    # No registered certificate: nobody would know whose signature to expect.
    monkeypatch.setattr(sig.OwnCertificateProvider, "anchors", lambda self: _anchors(good))
    r = rep.e.lead.post(f"{base}/signature", json=body)
    assert code(r) == "report.signer_profile_required"
    assert r.json()["error"]["message"] != "report.signer_profile_required"
    assert privileged(rep.e.provider, Role.ORG_ADMIN) is not None


def test_configuration() -> None:
    def settings(**kw: Any) -> Settings:
        return Settings(_env_file=None, **kw)  # type: ignore[call-arg]

    assert settings(environment="test", report_signature_provider="own_certificate")
    with pytest.raises(ValidationError) as e:
        settings(environment="staging", report_signature_provider="own_certificate")
    assert "own_certificate" in str(e.value) or "CA_" in str(e.value)
