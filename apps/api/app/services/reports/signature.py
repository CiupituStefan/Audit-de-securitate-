"""Report signatures (Sprint 06, extended in Sprint 06.1 for R24).

No qualified trust service provider (QTSP) is integrated. That is INCOMPLETE and needs
a contract, API credentials and the provider's documentation (see
docs/REPORTING_ARCHITECTURE.md). Until then publication stays disabled outside the
test environment. This module defines:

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
    vc = ValidationContext(
        trust_roots=anchors.roots,
        other_certs=anchors.intermediates,
        crls=anchors.crls,
        allow_fetching=anchors.allow_fetching,
        revocation_mode="hard-fail",
        moment=moment,
    )
    try:
        status = validate_pdf_signature(emb, signer_validation_context=vc, ts_validation_context=vc)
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
