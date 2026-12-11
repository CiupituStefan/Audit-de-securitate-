"""Independent validation of signed reports with the EU DSS library (Sprint 06.2).

A second validator, separate from the platform's own (pyHanko, ``signature.py``) and
from anything the provider reports: the command-line tool in ``apps/validator``
(EU Digital Signature Service, default ETSI EN 319 102-1 validation policy, EU
trusted lists loaded from the LOTL whose signers are the Official Journal
certificates pinned in ``app/services/trust/anchors``). It checks integrity,
coverage, the certificate chain, revocation, timestamps, the PAdES level and the
qualification (ETSI TS 119 615) at signing time from the trusted lists.

What is kept for each validation: the indication, sub-indication and qualification,
the signature format and signer, the validator and library versions, the time of
validation, the trusted lists used (sequence numbers, signature status) and the full
reports (ETSI validation report, DSS detailed report, diagnostic data), stored
next to the signed document with their SHA-256.
"""

from __future__ import annotations

import hashlib
import json
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from app.core.config import get_settings
from app.services.trust.anchors import ANCHOR_DIR, pinned_anchors

REPORT_FILES = (
    "etsi-validation-report.xml",
    "detailed-report.xml",
    "diagnostic-data.xml",
    "simple-report.xml",
)


class IndependentValidationError(Exception):
    pass


def oj_url() -> str:
    return str(pinned_anchors().provenance.get("oj_url", ""))


def run_dss(document: bytes, *, refresh: str = "online", territories: str = "") -> dict[str, Any]:
    """Run the DSS validator on ``document``. Returns its JSON result and the reports
    (name -> bytes). Never raises for a validation outcome; raises
    ``IndependentValidationError`` when the tool could not run."""
    settings = get_settings()
    cmd = shlex.split(settings.report_dss_validator_cmd)
    if not cmd or shutil.which(cmd[0]) is None:
        raise IndependentValidationError("validator_not_installed")
    with tempfile.TemporaryDirectory(prefix="ca-dss-") as tmp:
        doc_path = Path(tmp) / "signed.pdf"
        doc_path.write_bytes(document)
        reports_dir = Path(tmp) / "reports"
        args = [
            *cmd,
            "--document",
            str(doc_path),
            "--cache",
            settings.report_dss_cache_dir,
            "--oj-certs",
            str(ANCHOR_DIR),
            "--oj-url",
            oj_url(),
            "--lotl-url",
            settings.trust_lotl_url,
            "--refresh",
            refresh,
            "--reports-dir",
            str(reports_dir),
        ]
        if territories:
            args += ["--territories", territories]
        try:
            proc = subprocess.run(  # noqa: S603 - fixed argument vector, no shell
                args,
                capture_output=True,
                timeout=settings.report_dss_timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise IndependentValidationError("timeout") from None
        try:
            result = json.loads(proc.stdout.decode("utf-8").strip().splitlines()[-1])
        except (ValueError, IndexError):
            raise IndependentValidationError(f"no_result:exit{proc.returncode}") from None
        if result.get("result") != "COMPLETED":
            raise IndependentValidationError(str(result.get("error") or "error"))
        reports = {
            name: (reports_dir / name).read_bytes()
            for name in REPORT_FILES
            if (reports_dir / name).exists()
        }
    return {"result": result, "reports": reports}


def summarise(result: dict[str, Any], signed_sha256: str) -> dict[str, Any]:
    """The stored summary. ``indication`` is TOTAL_PASSED only for exactly one
    signature that DSS judged TOTAL_PASSED, on exactly these bytes."""
    signatures = result.get("signatures") or []
    out: dict[str, Any] = {
        "validator": result.get("validator"),
        "library": result.get("library"),
        "policy": result.get("policy"),
        "validation_time": result.get("validation_time"),
        "document_sha256": result.get("document_sha256"),
        "signatures_count": len(signatures),
        "trusted_lists": result.get("trusted_lists"),
    }
    if result.get("document_sha256") != signed_sha256:
        out.update(indication="TOTAL_FAILED", subindication="DOCUMENT_MISMATCH")
        return out
    if len(signatures) != 1:
        out.update(indication="INDETERMINATE", subindication="SIGNATURE_COUNT")
        return out
    s = signatures[0]
    out.update(
        indication=s.get("indication"),
        subindication=s.get("subindication"),
        qualification=s.get("qualification"),
        format=s.get("format"),
        signed_by=s.get("signed_by"),
        signing_time=s.get("signing_time"),
        best_signature_time=s.get("best_signature_time"),
        errors=(s.get("ades_errors") or []) + (s.get("qualification_errors") or []),
        warnings=(s.get("ades_warnings") or []) + (s.get("qualification_warnings") or []),
    )
    return out


def validate(signed: bytes) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Summary and reports for a signed document; a tool failure is an INDETERMINATE
    result (the signature cannot be accepted), never a pass."""
    settings = get_settings()
    digest = hashlib.sha256(signed).hexdigest()
    if settings.report_independent_validator == "off":
        return {"indication": "NOT_EXECUTED", "document_sha256": digest}, {}
    try:
        run = run_dss(signed)
    except IndependentValidationError as exc:
        return {
            "indication": "INDETERMINATE",
            "subindication": "VALIDATOR_UNAVAILABLE",
            "error": str(exc),
            "document_sha256": digest,
        }, {}
    summary = summarise(run["result"], digest)
    summary["reports"] = {
        name: hashlib.sha256(data).hexdigest() for name, data in run["reports"].items()
    }
    return summary, run["reports"]
