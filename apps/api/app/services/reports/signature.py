"""Report signatures (Sprint 06, extended in Sprint 06.1 for R24).

A remote signing service (QTSP) is not integrated: that needs a contract, credentials and
the provider's documentation (docs/REPORTING_ARCHITECTURE.md). Without one, an auditor
signs the approved PDF on their own computer with their own qualified certificate and
uploads the signed copy (``OwnCertificateProvider``). This module defines:

* ``SignatureProvider``: the contract an adapter for a real QTSP must implement.
  Signing is asynchronous: ``initiate`` (idempotency key, SHA-256 of the approved
  PDF/A, the document itself, a callback URL) returns the provider's transaction
  reference; the provider later calls back. The callback is authenticated
  (``verify_callback_hmac``: HMAC-SHA256 over timestamp and body, bounded clock skew).
  Its event id is stored and accepted once, so a replayed callback is refused. Its
  content is never trusted: the platform asks the provider for the ``status`` and
  fetches the signed document (``fetch_signed``).
* ``validate_pades``: the platform's own validation of a signed PDF with pyHanko,
  independent of what the provider says. It checks that the original approved bytes
  are preserved unchanged and covered by the signature, the signature's integrity, the
  certificate chain up to a trust anchor the operator configured from the EU trusted
  lists, revocation (hard-fail, CRL/OCSP) and expiry at signing time, and a trusted
  timestamp. The signature is reported ``qualified`` only if all that passes AND the
  signing certificate declares itself qualified (ETSI EN 319 412-5 QcCompliance) and
  on a QSCD (QcSSCD) AND it chains to an anchor marked as a qualified CA. A
  ``qualified: true`` reported by a provider is never used.
* ``OwnCertificateProvider``: nothing is sent anywhere. The signed copy comes from a person
  who could have changed the document before signing it, so ``validate_pades`` also
  compares the two files: only a signature may have been added, and its visible stamp may
  not cover text.
* ``SandboxSignatureProvider``: Ed25519 over the hash, a key generated in memory per
  process, ``legal_effect="none"``. R26: refused in every environment except ``test``
  (configuration validation and ``get_provider``). It never modifies the PDF.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.core.config import get_settings

logger = logging.getLogger(__name__)

QC_STATEMENTS_OID = "1.3.6.1.5.5.7.1.3"
QC_COMPLIANCE = "0.4.0.1862.1.1"  # ETSI EN 319 412-5: EU qualified certificate
QC_SSCD = "0.4.0.1862.1.4"  # private key on a qualified signature creation device

# PENDING / AUTHORIZATION: the provider waits for the signer to authenticate and
# authorise the signature (strong authentication with the QTSP); PROCESSING: the
# signature is being created; CANCELLED: the signer declined or the request was
# withdrawn (Sprint 06.2).
ProviderState = Literal[
    "PENDING", "AUTHORIZATION", "PROCESSING", "COMPLETED", "FAILED", "EXPIRED", "CANCELLED"
]


class SignatureUnavailableError(Exception):
    """No usable signature provider is configured."""


class ProviderUnavailableError(Exception):
    """The provider could not be reached or answered with a server error (outage,
    timeout). Transient: the request stays pending and is polled again."""


class ProviderAuthError(Exception):
    """The provider refused the platform's credentials (expired or revoked client
    certificate / token). Needs an operator: alerted at CRITICAL."""


class CallbackRejectedError(Exception):
    """A provider callback failed authentication (signature, clock skew, format)."""


@dataclass(frozen=True)
class SigningRequest:
    signature_id: str
    idempotency_key: str
    document_sha256: str
    document: bytes
    version_ref: str
    callback_url: str | None = None


@dataclass(frozen=True)
class InitiateResult:
    external_ref: str
    provider_status: ProviderState
    # A synchronous provider (the sandbox) returns the signed document at once.
    signed_document: bytes | None = None


@dataclass(frozen=True)
class StatusResult:
    state: ProviderState
    error_code: str | None = None


@dataclass(frozen=True)
class CallbackEvent:
    event_id: str
    external_ref: str
    state: ProviderState
    details: dict[str, Any] = field(default_factory=dict)


class SignatureProvider(Protocol):
    name: str
    version: str
    policy: str
    legal_effect: str

    def initiate(self, request: SigningRequest) -> InitiateResult: ...

    def status(self, external_ref: str) -> StatusResult: ...

    def fetch_signed(self, external_ref: str) -> bytes: ...

    def parse_callback(self, headers: dict[str, str], body: bytes) -> CallbackEvent: ...

    def validate(self, original: bytes, signed: bytes) -> dict[str, Any]: ...

    def cancel(self, external_ref: str) -> None: ...


def verify_callback_hmac(
    secret: bytes, headers: dict[str, str], body: bytes, *, max_skew: int, now: float | None = None
) -> None:
    """``X-CA-Timestamp: <unix seconds>`` and ``X-CA-Signature: sha256=<hex>`` over
    ``<timestamp>.<body>``. Constant-time comparison; bounded skew against replay."""
    lowered = {k.lower(): v for k, v in headers.items()}
    ts, sig = lowered.get("x-ca-timestamp", ""), lowered.get("x-ca-signature", "")
    if not ts.isdigit() or not sig.startswith("sha256=") or len(secret) < 32:
        raise CallbackRejectedError("malformed")
    if abs((now if now is not None else time.time()) - int(ts)) > max_skew:
        raise CallbackRejectedError("stale")
    expected = hmac.new(secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig.removeprefix("sha256=")):
        raise CallbackRejectedError("bad_signature")


def sign_callback(secret: bytes, body: bytes, ts: int) -> dict[str, str]:
    """The headers a provider sends (used by tests and by the provider contract docs)."""
    mac = hmac.new(secret, str(ts).encode() + b"." + body, hashlib.sha256).hexdigest()
    return {"X-CA-Timestamp": str(ts), "X-CA-Signature": f"sha256={mac}"}


# --- independent validation (PAdES) --------------------------------------------------------


@dataclass(frozen=True)
class TrustAnchors:
    """Loaded from ``CA_REPORT_QES_TRUST_ANCHORS_FILE`` (JSON):

    ``{"anchors": [{"pem": "...", "qualified": true, "source": "...",
    "retrieved_at": "..."}], "intermediates": ["<pem>"], "crls": ["<base64 DER>"],
    "allow_fetching": false}``

    ``qualified`` marks a CA certificate taken from an EU trusted list as a granted
    qualified service (CA/QC); ``source`` records where and when it was taken.
    """

    roots: list[Any]
    qualified_fingerprints: frozenset[str]
    intermediates: list[Any] = field(default_factory=list)
    crls: list[bytes] = field(default_factory=list)
    allow_fetching: bool = False
    sources: list[str] = field(default_factory=list)
    # Certificates of qualified time-stamping services: trusted for time stamps only.
    timestamp_roots: list[Any] = field(default_factory=list)
    # Sprint 06.2: when set (``from_trusted_lists``), "qualified" is decided from the
    # verified EU trusted lists (service status at signing time), not from a marking.
    lookup: Any = None

    @classmethod
    def from_trusted_lists(cls, db: Any, extra: TrustAnchors | None = None) -> TrustAnchors:
        """Anchors = the CA/QC service certificates of the accepted national trusted
        lists still in force (``app/services/trust``); ``extra`` adds intermediates,
        CRLs and the fetching switch of an operator file, never qualified markings."""
        from asn1crypto import x509 as asn1_x509

        from app.services.trust.qualified import TrustedListLookup

        lookup = TrustedListLookup(db)
        return cls(
            roots=[asn1_x509.Certificate.load(der) for der in lookup.anchor_certificates()],
            qualified_fingerprints=frozenset(),
            intermediates=list(extra.intermediates) if extra else [],
            crls=list(extra.crls) if extra else [],
            allow_fetching=extra.allow_fetching if extra else True,
            sources=lookup.sources,
            timestamp_roots=[
                asn1_x509.Certificate.load(der) for der in lookup.timestamp_certificates()
            ],
            lookup=lookup,
        )

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> TrustAnchors:
        from asn1crypto import pem, x509

        def load(text: str) -> Any:
            raw = text.encode()
            if pem.detect(raw):
                _, _, raw = pem.unarmor(raw)
            return x509.Certificate.load(raw)

        roots, qualified, sources = [], set(), []
        for item in data.get("anchors", []):
            cert = load(item["pem"])
            roots.append(cert)
            sources.append(str(item.get("source", "")))
            if item.get("qualified") is True:
                qualified.add(hashlib.sha256(cert.dump()).hexdigest())
        return cls(
            roots=roots,
            qualified_fingerprints=frozenset(qualified),
            intermediates=[load(p) for p in data.get("intermediates", [])],
            crls=[base64.b64decode(c) for c in data.get("crls", [])],
            allow_fetching=bool(data.get("allow_fetching", False)),
            sources=sources,
        )

    @classmethod
    def from_settings(cls) -> TrustAnchors | None:
        path = get_settings().report_qes_trust_anchors_file
        if not path:
            return None
        return cls.from_json(json.loads(Path(path).read_text(encoding="utf-8")))


def _qc_statements(cert: Any) -> set[str]:
    """OIDs of the QCStatements extension (RFC 3739 / ETSI EN 319 412-5)."""
    from asn1crypto import core

    class QcStatement(core.Sequence):  # type: ignore[misc]
        _fields = [
            ("statement_id", core.ObjectIdentifier),
            ("statement_info", core.Any, {"optional": True}),
        ]

    class QcStatements(core.SequenceOf):  # type: ignore[misc]
        _child_spec = QcStatement

    found: set[str] = set()
    for ext in cert["tbs_certificate"]["extensions"]:
        if ext["extn_id"].dotted != QC_STATEMENTS_OID:
            continue
        for stmt in QcStatements.load(ext["extn_value"].contents):
            found.add(stmt["statement_id"].dotted)
    return found


def validate_pades(
    original: bytes,
    signed: bytes,
    anchors: TrustAnchors,
    *,
    moment: datetime | None = None,
    expected_signer: dict[str, str] | None = None,
    expected_identifier_sha256: str | None = None,
) -> dict[str, Any]:
    """The platform's own validation of a PAdES-signed copy of ``original``."""
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko_certvalidator import ValidationContext

    out: dict[str, Any] = {
        "validator": "pyhanko-pades/1",
        "original_sha256": hashlib.sha256(original).hexdigest(),
        "signed_sha256": hashlib.sha256(signed).hexdigest(),
        "trust_sources": anchors.sources,
        "checks": {},
        "qualified": False,
        "result": "FAILED",
    }
    checks: dict[str, Any] = out["checks"]
    checks["original_preserved"] = signed[: len(original)] == original
    try:
        sigs = PdfFileReader(io.BytesIO(signed)).embedded_signatures
    except Exception as exc:  # malformed file
        out["error"] = f"unreadable: {type(exc).__name__}"
        return out
    checks["single_signature"] = len(sigs) == 1
    if len(sigs) != 1:
        return out
    emb = sigs[0]

    def check(*, fetching: bool, revocation: str) -> Any:
        def context(roots: list[Any]) -> Any:
            return ValidationContext(
                trust_roots=roots,
                other_certs=anchors.intermediates,
                crls=anchors.crls,
                allow_fetching=fetching,
                revocation_mode=revocation,
                moment=moment,
            )

        return validate_pdf_signature(
            emb,
            signer_validation_context=context(anchors.roots),
            ts_validation_context=context([*anchors.roots, *anchors.timestamp_roots]),
        )

    try:
        fetching = anchors.allow_fetching
        if fetching:
            # The addresses in a certificate are visited only once it is known to come from
            # a trusted authority: a made-up certificate cannot send the server anywhere.
            first = check(fetching=False, revocation="soft-fail")
            stamp = first.timestamp_validity
            fetching = bool(first.trusted and (stamp is None or stamp.trusted))
        status = check(fetching=fetching, revocation="hard-fail")
    except Exception as exc:
        out["error"] = f"validation: {type(exc).__name__}"
        return out
    # The signed revision must be exactly the original document plus the signature.
    signed_range = emb.signed_revision
    checks["covers_original"] = bool(
        checks["original_preserved"] and signed_range is not None and signed_range >= 0
    )
    checks["intact"] = bool(status.intact)
    checks["cryptographically_valid"] = bool(status.valid)
    checks["chain_trusted_and_not_revoked"] = bool(status.trusted) and not bool(status.revoked)
    checks["coverage"] = status.coverage.name if status.coverage else None
    # Sprint 06.2: the signature must cover the whole file. A signature that covers
    # only an earlier revision (content appended after signing) fails.
    checks["covers_whole_file"] = checks["coverage"] == "ENTIRE_FILE"
    checks.update(_what_was_added(original, signed))
    ts = status.timestamp_validity
    checks["timestamp_trusted"] = bool(ts is not None and ts.intact and ts.valid and ts.trusted)
    cert = status.signing_cert
    validity = cert["tbs_certificate"]["validity"]
    out["signer"] = {
        "subject": _masked_subject(cert.subject),
        "issuer": cert.issuer.human_friendly,
        "serial": str(cert.serial_number),
        "not_before": validity["not_before"].native.isoformat(),
        "not_after": validity["not_after"].native.isoformat(),
        "fingerprint_sha256": hashlib.sha256(cert.dump()).hexdigest(),
        # The subject serialNumber (natural person identifier) only as a hash.
        "identifier_sha256": identifier_sha256(cert.subject.native.get("serial_number")),
    }
    if ts is not None:
        out["timestamp"] = ts.timestamp.isoformat()
    if expected_signer:
        subject = cert.subject.native
        checks["signer_identity"] = all(subject.get(k) == v for k, v in expected_signer.items())
    elif expected_identifier_sha256:
        checks["signer_identity"] = out["signer"][
            "identifier_sha256"
        ] is not None and hmac.compare_digest(
            out["signer"]["identifier_sha256"], expected_identifier_sha256
        )
    else:
        checks["signer_identity"] = "NOT_CONFIGURED"
    qc = _qc_statements(cert)
    out["qc_statements"] = sorted(qc)
    chain_roots: set[str] = set()
    path = getattr(status, "validation_path", None)
    anchor_cert = getattr(getattr(path, "trust_anchor", None), "certificate", None)
    if anchor_cert is not None:
        chain_roots.add(hashlib.sha256(anchor_cert.dump()).hexdigest())
    # Revocation can only be checked if the certificate says where (CRL / OCSP).
    checks["revocation_source_present"] = bool(cert.crl_distribution_points or cert.ocsp_urls)
    required = (
        "original_preserved",
        "single_signature",
        "covers_original",
        "covers_whole_file",
        "only_signature_added",
        "stamp_clear_of_text",
        "intact",
        "cryptographically_valid",
        "chain_trusted_and_not_revoked",
        "revocation_source_present",
        "timestamp_trusted",
    )
    passed = all(checks.get(k) is True for k in required) and checks["signer_identity"] is not False
    out["result"] = "PASSED" if passed else "FAILED"
    if anchors.lookup is not None:
        signing_time = ts.timestamp if ts is not None else (moment or datetime.now(UTC))
        tl = [anchors.lookup.qualification(fp, signing_time) for fp in sorted(chain_roots)]
        qualified_anchor = any(r.get("qualified") for r in tl)
        out["trusted_list"] = tl
        out["qualification_source"] = "eu_trusted_lists"
    else:
        qualified_anchor = bool(chain_roots & anchors.qualified_fingerprints)
        out["qualification_source"] = "operator_anchor_file"
    out["qualified"] = bool(passed and QC_COMPLIANCE in qc and QC_SSCD in qc and qualified_anchor)
    out["qualified_basis"] = {
        "qc_compliance": QC_COMPLIANCE in qc,
        "qc_sscd": QC_SSCD in qc,
        "qualified_anchor": qualified_anchor,
    }
    return out


# What signing adds to the catalogue of a document, to a page and as the form of a signature.
_CATALOGUE_MAY_CHANGE = {"/AcroForm", "/DSS", "/Extensions", "/Metadata", "/Perms", "/Version"}
_PAGE_MAY_CHANGE = {"/Annots", "/Tabs"}
_FORM_KEYS = {"/Fields", "/SigFlags", "/DA", "/DR", "/Type"}


def _what_was_added(original: bytes, signed: bytes) -> dict[str, bool]:
    """A signature over the whole file proves who signed, not that the pages are the ones
    approved: an update that changes them can be appended first and signed with the rest.
    So everything the approved file contains must still be the same, with nothing more than
    one signature field added; any other difference is refused."""
    out = {"only_signature_added": False, "stamp_clear_of_text": False}
    if not signed.startswith(original):
        return out
    try:
        out["only_signature_added"] = _only_signature_added(original, signed)
        out["stamp_clear_of_text"] = _stamp_clear_of_text(signed)
    except Exception:  # a file that cannot be compared is not accepted
        logger.warning("a signed copy could not be compared with the approved report")
    return out


def _only_signature_added(original: bytes, signed: bytes) -> bool:
    import pikepdf

    def text(obj: Any) -> bytes:
        """The content of an object; what it refers to stays a reference."""
        if isinstance(obj, pikepdf.Stream):
            return bytes(obj.stream_dict.unparse()) + obj.read_raw_bytes()
        return bytes(obj.unparse(resolved=True)) if isinstance(obj, pikepdf.Object) else b""

    def value(owner: Any, key: str) -> bytes:
        found = owner.get(key)
        if found is None:
            return b""
        return bytes(found.unparse()) if isinstance(found, pikepdf.Object) else repr(found).encode()

    def same(old: Any, new: Any, except_for: set[str]) -> bool:
        return all(value(old, k) == value(new, k) for k in (set(old) | set(new)) - except_for)

    def annotations(page: Any) -> list[bytes]:
        return [bytes(a.unparse()) for a in page.get("/Annots", [])]

    with (
        pikepdf.open(io.BytesIO(original)) as before,
        pikepdf.open(io.BytesIO(signed), attempt_recovery=False) as after,
    ):
        if not same(before.Root, after.Root, _CATALOGUE_MAY_CHANGE):
            return False
        form = after.Root.get("/AcroForm")
        if "/AcroForm" in before.Root or form is None or not set(form) <= _FORM_KEYS:
            return False
        fields = list(form.get("/Fields", []))
        if len(fields) != 1 or fields[0].get("/FT") != "/Sig" or "/Kids" in fields[0]:
            return False
        field = bytes(fields[0].unparse())
        if {"/A", "/AA"} & set(fields[0]):
            return False  # something that happens on a click is not a signature
        # The pages are the same ones, in the same order.
        if [p.objgen for p in before.pages] != [p.objgen for p in after.pages]:
            return False
        handled = {before.Root.objgen}
        for described in (before.Root.get("/Metadata"), before.trailer.get("/Info")):
            if described is not None and described.is_indirect:
                handled.add(described.objgen)  # title, dates: not what the report says
        for old_page, new_page in zip(before.pages, after.pages, strict=True):
            old, new = old_page.obj, new_page.obj
            if not same(old, new, _PAGE_MAY_CHANGE):
                return False
            had, has = annotations(old), annotations(new)
            if [a for a in has if a != field] != had:
                return False
            handled.add(old.objgen)
            links = old.get("/Annots")
            if links is not None and links.is_indirect:
                handled.add(links.objgen)
        # Everything else (texts, pictures, fonts, bookmarks) is untouched.
        return all(
            text(obj) == text(after.get_object(obj.objgen))
            for obj in before.objects
            if obj.objgen not in handled
        )


def refusal(original: bytes, signed: bytes) -> str | None:
    """Why an uploaded copy cannot be the signed report, seen without any certificate, so
    that a wrong file is refused at once and the signing request stays open."""
    from pyhanko.pdf_utils.reader import PdfFileReader

    if not signed.startswith(original):
        return "other_document"
    try:
        count = len(PdfFileReader(io.BytesIO(signed)).embedded_signatures)
    except Exception:
        return "unreadable"
    if count != 1:
        return "one_signature"
    added = _what_was_added(original, signed)
    if not added["only_signature_added"]:
        return "changed"
    return None if added["stamp_clear_of_text"] else "stamp_over_text"


def _stamp_clear_of_text(signed: bytes) -> bool:
    """A visible signature is drawn over the page: it may not hide what was approved."""
    from pypdf import PdfReader

    for page in PdfReader(io.BytesIO(signed)).pages:
        stamps = []
        for ref in page.get("/Annots") or []:
            a = ref.get_object()
            if a.get("/Subtype") == "/Widget":
                x1, y1, x2, y2 = (float(v) for v in a["/Rect"])
                box = (min(x1, x2), min(y1, y2), max(x1, x2), max(y1, y2))
                if box[0] < box[2] and box[1] < box[3]:
                    stamps.append(box)
        if not stamps:
            continue
        if page.get("/Rotate"):
            return False  # reports have no turned pages
        found: list[tuple[float, float, float, float]] = []

        def seen(
            text: str,
            cm: list[float],
            tm: list[float],
            font: Any,
            size: float,
            found: list[tuple[float, float, float, float]] = found,
        ) -> None:
            shown = text.strip()
            if not shown:
                return
            # Where the piece of text starts, in page units; its width is estimated wide.
            x = tm[4] * cm[0] + tm[5] * cm[2] + cm[4]
            y = tm[4] * cm[1] + tm[5] * cm[3] + cm[5]
            height = abs(float(size) * tm[3] * cm[3]) or float(size)
            found.append((x, y - height * 0.3, x + height * 0.7 * len(shown), y + height))

        page.extract_text(visitor_text=seen)
        for sx1, sy1, sx2, sy2 in stamps:
            for x1, y1, x2, y2 in found:
                if x1 < sx2 and sx1 < x2 and y1 < sy2 and sy1 < y2:
                    return False
    return True


def _masked_subject(name: Any) -> str:
    """The subject for display and storage, with the serialNumber (a natural person's
    national identifier for QES certificates) masked to its last four characters."""
    serial = name.native.get("serial_number")
    text = str(name.human_friendly)
    if serial:
        text = text.replace(str(serial), "…" + str(serial)[-4:])
    return text


def identifier_sha256(value: str | None) -> str | None:
    """SHA-256 of a certificate subject serialNumber (ETSI EN 319 412-1 semantics
    identifier such as ``PNORO-...``), normalised: trimmed, upper case."""
    if not value:
        return None
    return hashlib.sha256(value.strip().upper().encode()).hexdigest()


# --- the auditor's own certificate ---------------------------------------------------------


class OwnCertificateProvider:
    """The auditor signs on their own computer and uploads the signed copy."""

    name = "own_certificate"
    version = "own-certificate/1"
    policy = "qes-pades-b-t"
    legal_effect = "unknown_until_validated"

    def initiate(self, request: SigningRequest) -> InitiateResult:
        return InitiateResult(
            external_ref=f"own-{request.signature_id}", provider_status="AUTHORIZATION"
        )

    def status(self, external_ref: str) -> StatusResult:
        return StatusResult(state="AUTHORIZATION")  # only the upload moves it on

    def fetch_signed(self, external_ref: str) -> bytes:
        raise SignatureUnavailableError("the signed copy is uploaded by the signer")

    def parse_callback(self, headers: dict[str, str], body: bytes) -> CallbackEvent:
        raise CallbackRejectedError("nobody calls back")

    def cancel(self, external_ref: str) -> None:
        return None

    def anchors(self) -> TrustAnchors:
        from app.db.session import get_sessionmaker

        with get_sessionmaker()() as db:
            return TrustAnchors.from_trusted_lists(db, TrustAnchors.from_settings())

    def validate(self, original: bytes, signed: bytes) -> dict[str, Any]:
        anchors = self.anchors()
        if not anchors.roots:
            return {"result": "FAILED", "qualified": False, "error": "no_trusted_list"}
        return validate_pades(original, signed, anchors)


# --- sandbox (tests only) -----------------------------------------------------------------


class SandboxSignatureProvider:
    name = "sandbox"
    version = "sandbox-ed25519/2"
    policy = "sandbox-test"
    legal_effect = "none"

    def __init__(self) -> None:
        self._key = Ed25519PrivateKey.generate()
        raw = self._key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self._public = base64.b64encode(raw).decode()

    @staticmethod
    def _message(artifact_sha256: str, version_ref: str) -> bytes:
        return f"cyberaudit-report-sandbox/1:{version_ref}:{artifact_sha256}".encode()

    def initiate(self, request: SigningRequest) -> InitiateResult:
        sig = self._key.sign(self._message(request.document_sha256, request.version_ref))
        doc = {
            "type": "sandbox-detached-signature",
            "algorithm": "Ed25519",
            "artifact_sha256": request.document_sha256,
            "version_ref": request.version_ref,
            "signature": base64.b64encode(sig).decode(),
            "public_key": self._public,
            "notice": "Test signature. Not a qualified or advanced electronic signature; "
            "no legal effect.",
        }
        return InitiateResult(
            external_ref=f"sandbox-{request.signature_id}",
            provider_status="COMPLETED",
            signed_document=json.dumps(doc, sort_keys=True).encode(),
        )

    def status(self, external_ref: str) -> StatusResult:
        return StatusResult(state="COMPLETED")

    def fetch_signed(self, external_ref: str) -> bytes:
        raise SignatureUnavailableError("the sandbox returns the signature synchronously")

    def parse_callback(self, headers: dict[str, str], body: bytes) -> CallbackEvent:
        raise CallbackRejectedError("the sandbox does not call back")

    def cancel(self, external_ref: str) -> None:
        return None  # synchronous: nothing in flight

    def validate(self, original: bytes, signed: bytes) -> dict[str, Any]:
        out: dict[str, Any] = {
            "validator": "sandbox-ed25519/1",
            "result": "FAILED",
            "qualified": False,
            "notice": "Test signature, no legal effect.",
        }
        try:
            doc = json.loads(signed)
            digest = hashlib.sha256(original).hexdigest()
            if doc.get("artifact_sha256") != digest:
                out["error"] = "hash_mismatch"
                return out
            key = Ed25519PublicKey.from_public_bytes(base64.b64decode(doc["public_key"]))
            key.verify(
                base64.b64decode(doc["signature"]), self._message(digest, doc["version_ref"])
            )
        except (InvalidSignature, ValueError, KeyError, TypeError):
            out["error"] = "invalid_signature"
            return out
        out["result"] = "PASSED"
        out["signer"] = {
            "type": "sandbox-key",
            "fingerprint_sha256": hashlib.sha256(base64.b64decode(doc["public_key"])).hexdigest(),
        }
        return out

    @property
    def certificate(self) -> dict[str, Any]:
        return {
            "type": "sandbox-key",
            "public_key": self._public,
            "fingerprint_sha256": hashlib.sha256(base64.b64decode(self._public)).hexdigest(),
            "trusted": False,
            "notice": "Test signature. Not a qualified or advanced electronic signature; "
            "no legal effect.",
        }


@lru_cache(maxsize=1)
def _sandbox() -> SandboxSignatureProvider:
    return SandboxSignatureProvider()


def get_provider() -> SignatureProvider:
    settings = get_settings()
    if settings.report_signature_provider == "sandbox":
        if settings.environment != "test":
            # Also refused at start-up (configuration validation); checked again here.
            raise SignatureUnavailableError("sandbox signatures are for tests only (R26)")
        return _sandbox()
    if settings.report_signature_provider == "own_certificate":
        return OwnCertificateProvider()
    if settings.report_signature_provider == "remote_qes":
        # No QTSP adapter exists (R24 INCOMPLETE): the configuration is accepted only so
        # that the trust anchors and callback secret can be prepared.
        raise SignatureUnavailableError("no qualified trust service provider is integrated")
    raise SignatureUnavailableError("no signature provider is configured")


def publication_allowed(
    provider_name: str,
    validation: dict[str, Any],
    qualified: bool,
    independent: dict[str, Any] | None = None,
    signed_sha256: str | None = None,
) -> bool:
    """Publication policy: the platform's validation passed (re-run before publishing)
    and, except for the test-only sandbox, the signature is qualified according to both
    that validation and the independent DSS validation (TOTAL_PASSED, QESig) of exactly
    the stored signed document."""
    if validation.get("result") != "PASSED":
        return False
    if provider_name == "sandbox":
        return get_settings().environment == "test"
    independent = independent or {}
    return (
        qualified
        and validation.get("qualified") is True
        and independent.get("indication") == "TOTAL_PASSED"
        and independent.get("qualification") == "QESig"
        and signed_sha256 is not None
        and independent.get("document_sha256") == signed_sha256
    )


def provider_status() -> dict[str, Any]:
    """What the UI may say about signing (never claims a capability that is missing)."""
    try:
        p = get_provider()
    except SignatureUnavailableError:
        return {"available": False, "provider": None, "qualified": False, "legal_effect": None}
    return {
        "available": True,
        "provider": p.name,
        # Whether a signature is qualified is known only after validation.
        "qualified": False,
        "legal_effect": p.legal_effect,
    }
