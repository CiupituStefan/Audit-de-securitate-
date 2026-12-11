"""PDF/A-2b conversion and validation of final report PDFs (Sprint 06.1).

Profile ``pdfa-2b/1`` (ISO 19005-2, conformance level B: visual reproducibility):

* reportlab renders the PDF with embedded TrueType fonts only (DejaVu Sans, which has
  the Romanian letters ă â î ș ț and their capitals), in ``invariant`` mode;
* ``to_pdfa`` then adds what PDF/A needs and reportlab does not write: an sRGB output
  intent (``icc/sRGB-lcms.icc``, generated once with LittleCMS through Pillow and
  committed, so it never changes), an XMP metadata packet with the PDF/A
  identification (part 2, conformance B) that matches the document information
  dictionary, the document language, and a deterministic file identifier. The dates
  come from the caller (the approval time of the version), so the same version always
  gives the same bytes.

PDF/A is an archival format. It is not an electronic signature and says nothing about
who approved the report: that is the signature's role.

Validation is done by veraPDF (https://verapdf.org), the reference validator of the
PDF Association, run as a separate process (``CA_REPORT_PDFA_VALIDATOR_PATH``) with
the PDF/A-2B profile. The summary of its report is stored with the job and with the
version. A non-compliant result is an error: the approval fails and nothing is stored
as final. PDF/UA (accessibility, ISO 14289) is not claimed: tagged PDF is not produced.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import tempfile
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

import pikepdf

from app.core.config import get_settings

PROFILE = "pdfa-2b/1"
FLAVOUR = "2b"
ICC_PATH = Path(__file__).with_name("icc") / "sRGB-lcms.icc"
ICC_SHA256 = "dde111128489642a9a2927a5b823d0ee555ecb7d8b93ad24df3eed7b66eb9942"
OUTPUT_CONDITION = "sRGB IEC61966-2.1"
PRODUCER = "CYBERAUDIT PRO report renderer (reportlab, pikepdf)"
CREATOR = "CYBERAUDIT PRO"


class PdfaValidationError(Exception):
    """The PDF is not PDF/A compliant, or it could not be validated."""

    def __init__(self, code: str, result: dict[str, Any]) -> None:
        super().__init__(code)
        self.code = code
        self.result = result


@lru_cache(maxsize=1)
def _icc() -> bytes:
    data = ICC_PATH.read_bytes()
    if hashlib.sha256(data).hexdigest() != ICC_SHA256:
        raise RuntimeError("the committed sRGB ICC profile was modified")
    return data


def _pdf_date(value: datetime) -> str:
    return value.astimezone(UTC).strftime("D:%Y%m%d%H%M%S+00'00'")


def _xmp_date(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _xmp(title: str, lang: str, created: datetime) -> bytes:
    t, d = escape(title), _xmp_date(created)
    packet = f"""<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about=""
    xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/"
    xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:xmp="http://ns.adobe.com/xap/1.0/"
    xmlns:pdf="http://ns.adobe.com/pdf/1.3/">
   <pdfaid:part>2</pdfaid:part>
   <pdfaid:conformance>B</pdfaid:conformance>
   <dc:format>application/pdf</dc:format>
   <dc:title><rdf:Alt><rdf:li xml:lang="x-default">{t}</rdf:li></rdf:Alt></dc:title>
   <dc:language><rdf:Bag><rdf:li>{escape(lang)}</rdf:li></rdf:Bag></dc:language>
   <xmp:CreatorTool>{CREATOR}</xmp:CreatorTool>
   <xmp:CreateDate>{d}</xmp:CreateDate>
   <xmp:ModifyDate>{d}</xmp:ModifyDate>
   <xmp:MetadataDate>{d}</xmp:MetadataDate>
   <pdf:Producer>{escape(PRODUCER)}</pdf:Producer>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>"""
    return packet.encode("utf-8")


def to_pdfa(pdf: bytes, *, title: str, lang: str, created: datetime) -> bytes:
    """Add the PDF/A-2b requirements to a reportlab PDF. Deterministic."""
    with pikepdf.open(io.BytesIO(pdf)) as doc:
        icc = doc.make_stream(_icc())
        icc.N = 3
        doc.Root.OutputIntents = pikepdf.Array(
            [
                pikepdf.Dictionary(
                    Type=pikepdf.Name.OutputIntent,
                    S=pikepdf.Name.GTS_PDFA1,
                    OutputConditionIdentifier=pikepdf.String(OUTPUT_CONDITION),
                    Info=pikepdf.String(OUTPUT_CONDITION),
                    DestOutputProfile=icc,
                )
            ]
        )
        meta = doc.make_stream(_xmp(title, lang, created))
        meta.Type = pikepdf.Name.Metadata
        meta.Subtype = pikepdf.Name.XML
        doc.Root.Metadata = meta
        doc.Root.Lang = pikepdf.String(lang)
        # PDF/A: every annotation (here: the table-of-contents links) is printable.
        for page in doc.pages:
            for annot in page.get("/Annots", []):
                annot.F = 4
        info = pikepdf.Dictionary(
            Title=pikepdf.String(title),
            Creator=pikepdf.String(CREATOR),
            Producer=pikepdf.String(PRODUCER),
            CreationDate=pikepdf.String(_pdf_date(created)),
            ModDate=pikepdf.String(_pdf_date(created)),
        )
        doc.trailer.Info = doc.make_indirect(info)
        out = io.BytesIO()
        doc.save(
            out,
            deterministic_id=True,
            compress_streams=True,
            object_stream_mode=pikepdf.ObjectStreamMode.disable,
        )
        return out.getvalue()


# --- validation ----------------------------------------------------------------------------


def validator_path() -> str | None:
    configured = get_settings().report_pdfa_validator_path
    if configured and os.access(configured, os.X_OK):
        return configured
    return None


@lru_cache(maxsize=4)
def _validator_version(path: str) -> str:
    out = subprocess.run(  # noqa: S603 (configured executable, no shell)
        [path, "--version"], capture_output=True, text=True, timeout=120, check=False
    )
    for line in out.stdout.splitlines():
        if line.startswith("veraPDF"):
            return line.strip()
    return "unknown"


def _summary(report: dict[str, Any]) -> tuple[bool, list[dict[str, Any]], str | None]:
    jobs = report.get("report", {}).get("jobs", [])
    if not jobs:
        return False, [], "no_job"
    job = jobs[0]
    results = job.get("validationResult") or []
    if isinstance(results, dict):
        results = [results]
    if not results:
        return False, [], str(job.get("taskException", {}).get("message", "no_result"))[:200]
    res = results[0]
    failed: list[dict[str, Any]] = []
    for rule in res.get("details", {}).get("ruleSummaries", []) or []:
        if rule.get("ruleStatus") == "FAILED" or rule.get("failedChecks", 0):
            failed.append(
                {
                    "clause": rule.get("clause"),
                    "test": rule.get("testNumber"),
                    "failed_checks": rule.get("failedChecks"),
                    "description": str(rule.get("description", ""))[:300],
                }
            )
    return bool(res.get("compliant")), failed[:50], None


def validate(pdf: bytes) -> dict[str, Any]:
    """Validate with veraPDF (PDF/A-2B). Returns the stored result; never raises for a
    non-compliant file (``status`` says it); raises only if veraPDF is not available."""
    path = validator_path()
    at = datetime.now(UTC).isoformat()
    base: dict[str, Any] = {
        "profile": PROFILE,
        "flavour": "PDF/A-2B",
        "validator": "veraPDF",
        "pdf_sha256": hashlib.sha256(pdf).hexdigest(),
        "validated_at": at,
        "pdf_ua": "NOT_CLAIMED",
    }
    if path is None:
        raise PdfaValidationError("pdfa.validator_unavailable", {**base, "status": "ERROR"})
    timeout = get_settings().report_pdfa_validator_timeout_seconds
    with tempfile.TemporaryDirectory(prefix="ca-pdfa-") as tmp:
        target = Path(tmp) / "report.pdf"
        target.write_bytes(pdf)
        try:
            out = subprocess.run(  # noqa: S603 (configured executable, fixed arguments)
                [path, "--flavour", FLAVOUR, "--format", "json", str(target)],
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise PdfaValidationError(
                "pdfa.validator_timeout", {**base, "status": "ERROR"}
            ) from None
    try:
        report = json.loads(out.stdout.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        raise PdfaValidationError(
            "pdfa.validator_output", {**base, "status": "ERROR", "exit_code": out.returncode}
        ) from None
    compliant, failed, error = _summary(report)
    result = {
        **base,
        "validator_version": _validator_version(path),
        "status": "PASSED" if compliant else "FAILED",
        "compliant": compliant,
        "failed_rules": failed,
        "report_sha256": hashlib.sha256(out.stdout).hexdigest(),
    }
    if error:
        result["error"] = error
    return result


def not_executed(pdf: bytes) -> dict[str, Any]:
    """Result recorded when validation is switched off (test environment only)."""
    return {
        "profile": PROFILE,
        "flavour": "PDF/A-2B",
        "validator": None,
        "pdf_sha256": hashlib.sha256(pdf).hexdigest(),
        "status": "NOT_EXECUTED",
        "environment": "test",
        "pdf_ua": "NOT_CLAIMED",
    }


def check(pdf: bytes) -> dict[str, Any]:
    """Validate according to the configuration; a failed validation is an error."""
    settings = get_settings()
    if settings.report_pdfa_validation == "off":
        if settings.environment != "test":  # also refused by the configuration
            raise PdfaValidationError("pdfa.validation_required", not_executed(pdf))
        return not_executed(pdf)
    result = validate(pdf)
    if result["status"] != "PASSED":
        raise PdfaValidationError("pdfa.not_compliant", result)
    return result
