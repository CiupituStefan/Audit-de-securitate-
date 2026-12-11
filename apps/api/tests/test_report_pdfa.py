"""PDF/A-2b of final report PDFs, validated with veraPDF (Sprint 06.1).

These tests run the real validator. When veraPDF is not installed they are skipped,
unless ``CA_REQUIRE_VERAPDF=1`` (set in CI, where it is installed), in which case its
absence is a failure: the PDF/A claim must not pass silently untested.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
from datetime import UTC, datetime
from typing import Any

import pikepdf
import pytest
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.services.reports import pdfa
from app.services.reports import render as rnd
from app.services.reports import templates as tpl
from app.services.reports import workflow as wf
from tests.test_report_jobs import approve, awaiting
from tests.test_reports import Rep, approved, cloud, eng, privileged, rep  # noqa: F401

CREATED = datetime(2026, 12, 11, 9, 30, tzinfo=UTC)
DIACRITICS = "ĂÂÎȘȚ ăâîșț — Raport de audit: vulnerabilități, măsuri și excepții"


@pytest.fixture(autouse=True)
def verapdf(monkeypatch: pytest.MonkeyPatch) -> str:
    path = pdfa.validator_path()
    if path is None:
        if os.environ.get("CA_REQUIRE_VERAPDF") == "1":
            pytest.fail("veraPDF is required (CA_REQUIRE_VERAPDF=1) but was not found")
        pytest.skip("veraPDF is not installed (see apps/api/infra/verapdf/install.sh)")
    monkeypatch.setattr(get_settings(), "report_pdfa_validation", "verapdf")
    return path


def big_document(lang: str = "ro") -> tpl.Document:
    rows = [
        [f"CA-{i:04d}", f"Vulnerabilitate {i} — {DIACRITICS}", "RIDICAT", "Remediere în curs"]
        for i in range(400)
    ]
    blocks: list[dict[str, Any]] = [
        tpl.h(1, "1. Sinteză — " + DIACRITICS),
        tpl.p("Textul raportului conține diacritice românești: " + DIACRITICS),
        tpl.kv([("Auditor", "Ștefan Țărănescu"), ("Organizație", "Întreprinderea Ăâ SRL")]),
        tpl.bullets([DIACRITICS, "Limitări: testele nu acoperă rețeaua internă."]),
        tpl.h(1, "2. Constatări"),
        tpl.table(["ID", "Titlu", "Risc", "Stare"], rows, [0.12, 0.5, 0.18, 0.2]),
        tpl.h(1, "Anexa A — documente"),
        tpl.table(["Fișier", "SHA-256"], [[f"anexă-{i}.pdf", "a" * 64] for i in range(40)]),
        tpl.h(2, "Anexa B — note"),
        tpl.p("Ultima pagină. " * 50),
    ]
    return tpl.Document(
        title="Raport tehnic — " + DIACRITICS,
        subtitle="Versiunea 1",
        final=True,
        lang=lang,
        header="CYBERAUDIT PRO",
        blocks=blocks,
    )


def pdfa_bytes(doc: tpl.Document) -> bytes:
    return wf.render_document(doc, pdfa.PROFILE, CREATED).pdf


def test_large_romanian_report_is_pdfa_2b() -> None:
    pdf = pdfa_bytes(big_document())
    result = pdfa.check(pdf)
    assert result["status"] == "PASSED", result["failed_rules"]
    assert result["compliant"] is True and result["failed_rules"] == []
    assert result["flavour"] == "PDF/A-2B" and result["validator"] == "veraPDF"
    assert result["validator_version"].startswith("veraPDF")
    assert result["pdf_sha256"] == hashlib.sha256(pdf).hexdigest()
    assert result["pdf_ua"] == "NOT_CLAIMED"
    with pikepdf.open(io.BytesIO(pdf)) as doc:
        assert len(doc.pages) > 10  # multiple pages: the 400-row table spans many


def test_structure_fonts_metadata_and_output_intent() -> None:
    pdf = pdfa_bytes(big_document("en"))
    with pikepdf.open(io.BytesIO(pdf)) as doc:
        fonts: dict[str, bool] = {}
        for page in doc.pages:
            for font in page.Resources.get("/Font", {}).values():
                for desc_font in font.get("/DescendantFonts", [font]):
                    desc = desc_font.get("/FontDescriptor")
                    name = str(desc_font.get("/BaseFont"))
                    fonts[name] = desc is not None and "/FontFile2" in desc
        assert fonts and all(fonts.values()), fonts  # every font is embedded TrueType
        assert all("DejaVu" in name for name in fonts), fonts  # no base-14 fallback
        intent = doc.Root.OutputIntents[0]
        assert intent.S == pikepdf.Name.GTS_PDFA1
        icc = intent.DestOutputProfile.read_bytes()
        assert hashlib.sha256(icc).hexdigest() == pdfa.ICC_SHA256
        assert str(doc.Root.Lang) == "en"
        xmp = doc.Root.Metadata.read_bytes().decode("utf-8")
        assert "<pdfaid:part>2</pdfaid:part>" in xmp
        assert "<pdfaid:conformance>B</pdfaid:conformance>" in xmp
        assert "2026-12-11T09:30:00+00:00" in xmp
        assert str(doc.trailer.Info.CreationDate) == "D:20261211093000+00'00'"
        assert "/Encrypt" not in doc.trailer


def test_output_is_deterministic() -> None:
    doc = big_document()
    assert pdfa_bytes(doc) == pdfa_bytes(doc)


def test_text_with_diacritics_is_extractable() -> None:
    pdf = pdfa_bytes(big_document())
    # The embedded subset fonts carry a ToUnicode map, so the text can be searched.
    with pikepdf.open(io.BytesIO(pdf)) as doc:
        for page in doc.pages[:2]:
            for font in page.Resources.get("/Font", {}).values():
                assert "/ToUnicode" in font


def test_plain_pdf_is_refused() -> None:
    """The Sprint 06 output (no output intent, no XMP) is not PDF/A: an error."""
    plain = rnd.render_pdf(big_document())
    with pytest.raises(pdfa.PdfaValidationError) as exc:
        pdfa.check(plain)
    assert exc.value.code == "pdfa.not_compliant"
    assert exc.value.result["status"] == "FAILED"
    assert exc.value.result["failed_rules"]
    clauses = {r["clause"] for r in exc.value.result["failed_rules"]}
    assert any(re.match(r"6\.", c or "") for c in clauses), clauses


def test_missing_validator_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "report_pdfa_validator_path", "/nonexistent/verapdf")
    with pytest.raises(pdfa.PdfaValidationError) as exc:
        pdfa.check(pdfa_bytes(big_document()))
    assert exc.value.code == "pdfa.validator_unavailable"


def test_approval_stores_the_validation(rep: Rep, db: Session) -> None:  # noqa: F811
    _rid, v = approved(rep)
    assert v["status"] == "APPROVED"
    assert v["artifact_profile"] == "pdfa-2b/1"
    validation = v["artifact_validation"]
    assert validation["status"] == "PASSED" and validation["validator"] == "veraPDF"
    assert validation["pdf_sha256"] == v["artifact_pdf_sha256"]
    job = v["render_jobs"][0]
    assert job["status"] == "COMPLETED"


def test_non_compliant_output_fails_the_approval(
    rep: Rep,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Simulate a renderer regression: the PDF/A conversion is skipped.
    monkeypatch.setattr(pdfa, "to_pdfa", lambda pdf, **_: pdf)
    rid, vid = awaiting(rep)
    resp = approve(rep, rid, vid)
    assert resp.status_code == 200, resp.text
    v = rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}").json()
    assert v["status"] == "REVIEWER_APPROVAL"  # nothing was stored as final
    assert v["artifact_pdf_sha256"] is None
    job = v["render_jobs"][0]
    assert job["status"] == "FAILED" and job["error_code"] == "pdfa.not_compliant"
    assert job["attempts"] == 1  # a deterministic failure is not retried
