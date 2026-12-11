"""EU trusted lists (ETSI TS 119 612): signature verification and parsing.

Only the part of a document covered by a verified XML signature is parsed
(``signxml`` returns it): text outside the signed reference is never read, so a
list cannot be extended by wrapping unsigned content around a signed one. The
signing certificate must be one that the caller allows:

* the List of Trusted Lists (LOTL): one of the certificates published in the Official
  Journal of the EU (``anchors.py``);
* a national trusted list: one of the certificates announced for that territory in the
  verified LOTL (``OtherTSLPointer`` / ``ServiceDigitalIdentity``).

A provider's name in a list proves nothing by itself: what is returned is each
*service* with its type, current status, status history, digital identities and
extensions, and ``qualified_status_at`` answers for one service at one moment.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from lxml import etree

NS = {
    "tsl": "http://uri.etsi.org/02231/v2#",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
    "tslx": "http://uri.etsi.org/02231/v2/additionaltypes#",
    "ecc": "http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#",
}
T = "{" + NS["tsl"] + "}"
XML_LANG = "{http://www.w3.org/XML/1998/namespace}lang"

SVC_TYPE = "http://uri.etsi.org/TrstSvc/Svctype/"
STATUS = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/"
GRANTED = STATUS + "granted"
# Statuses that, before eIDAS (1.7.2016), meant a qualified service under Directive
# 1999/93/EC (ETSI TS 119 612 Annex J / the EU trusted list rules).
PRE_EIDAS_QUALIFIED = {
    STATUS + "accredited",
    STATUS + "undersupervision",
    STATUS + "supervisionincessation",
}
EIDAS_START = datetime(2016, 7, 1, tzinfo=UTC)

CA_QC = SVC_TYPE + "CA/QC"
QTST = SVC_TYPE + "TSA/QTST"
REMOTE_QSCD = SVC_TYPE + "RemoteQSigCDManagement/Q"
REMOTE_QSEAL_CD = SVC_TYPE + "RemoteQSealCDManagement/Q"
QES_VALIDATION = SVC_TYPE + "QESValidation/Q"
FOR_ESIGNATURES = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures"
FOR_ESEALS = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSeals"

MAX_LIST_BYTES = 32 * 1024 * 1024


class TrustListError(Exception):
    """A list was refused. ``code`` is safe to store and display."""

    def __init__(self, code: str, detail: str | None = None) -> None:
        super().__init__(code if not detail else f"{code}: {detail}")
        self.code = code
        self.detail = (detail or "")[:300] or None


def cert_sha256(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def _parser() -> etree.XMLParser:
    return etree.XMLParser(
        resolve_entities=False, no_network=True, huge_tree=False, remove_comments=True
    )


def _text(el: Any, path: str) -> str | None:
    found = el.find(path, NS) if el is not None else None
    if found is None or found.text is None:
        return None
    return str(found.text).strip()


def _dt(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)


def _names(el: Any, path: str) -> dict[str, str]:
    out: dict[str, str] = {}
    if el is None:
        return out
    for name in el.findall(path, NS):
        if name.text:
            out[name.get(XML_LANG) or ""] = name.text.strip()
    return out


def _pick(names: dict[str, str]) -> str:
    return names.get("en") or next(iter(names.values()), "")


@dataclass(frozen=True)
class VerifiedList:
    root: Any  # the signed TrustServiceStatusList element
    signer_der: bytes
    signer_sha256: str
    signer_subject: str
    sha256: str
    size: int


def verify_list(raw: bytes, allowed: dict[str, bytes]) -> VerifiedList:
    """Verify the enveloped XML signature of a trusted list with one of the ``allowed``
    certificates (SHA-256 of the DER -> DER) and return the signed content only."""
    from signxml.exceptions import InvalidInput, InvalidSignature
    from signxml.verifier import XMLVerifier

    if len(raw) > MAX_LIST_BYTES:
        raise TrustListError("too_large")
    try:
        doc = etree.fromstring(raw, _parser())
    except etree.XMLSyntaxError as exc:
        raise TrustListError("malformed", str(exc)) from None
    if doc.tag != T + "TrustServiceStatusList":
        raise TrustListError("not_a_trusted_list")
    signatures = doc.findall("ds:Signature", NS)
    if len(signatures) != 1:
        raise TrustListError("signature_count", str(len(signatures)))
    embedded = [
        "".join(c.text.split())
        for c in signatures[0].findall("ds:KeyInfo/ds:X509Data/ds:X509Certificate", NS)
        if c.text
    ]
    candidates: list[bytes] = []
    for b64 in embedded:
        der = base64.b64decode(b64)
        if cert_sha256(der) in allowed:
            candidates.append(der)
    if not embedded:
        candidates = list(allowed.values())
    if not candidates:
        raise TrustListError("signer_not_allowed")
    last_error = "signature_invalid"
    for der in candidates:
        pem = x509.load_der_x509_certificate(der).public_bytes(Encoding.PEM)
        try:
            results = XMLVerifier().verify(
                raw, x509_cert=pem.decode(), expect_references=True, parser=_parser()
            )
        except (InvalidSignature, InvalidInput) as exc:
            last_error = type(exc).__name__
            continue
        if not isinstance(results, list):
            results = [results]
        for result in results:
            signed = result.signed_xml
            if signed is not None and signed.tag == T + "TrustServiceStatusList":
                cert = x509.load_der_x509_certificate(der)
                return VerifiedList(
                    root=signed,
                    signer_der=der,
                    signer_sha256=cert_sha256(der),
                    signer_subject=cert.subject.rfc4514_string(),
                    sha256=hashlib.sha256(raw).hexdigest(),
                    size=len(raw),
                )
        last_error = "list_not_signed"
    raise TrustListError("signature_invalid", last_error)


# --- scheme information ------------------------------------------------------------------


@dataclass(frozen=True)
class Pointer:
    territory: str
    location: str
    mime_type: str | None
    certificates: dict[str, bytes]  # sha256 -> DER


@dataclass(frozen=True)
class SchemeInfo:
    territory: str
    sequence_number: int
    tsl_type: str
    version: int
    issued_at: datetime
    next_update: datetime | None
    operator: str
    pointers: list[Pointer] = field(default_factory=list)
    scheme_uris: list[str] = field(default_factory=list)


def _digital_ids(el: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"certificates": [], "subjects": [], "skis": []}
    if el is None:
        return out
    for did in el.findall("tsl:DigitalId", NS):
        cert = _text(did, "tsl:X509Certificate")
        if cert:
            out["certificates"].append("".join(cert.split()))
        subject = _text(did, "tsl:X509SubjectName")
        if subject:
            out["subjects"].append(subject)
        ski = _text(did, "tsl:X509SKI")
        if ski:
            out["skis"].append(ski)
    return out


def scheme_info(root: Any) -> SchemeInfo:
    si = root.find("tsl:SchemeInformation", NS)
    if si is None:
        raise TrustListError("no_scheme_information")
    try:
        seq = int(_text(si, "tsl:TSLSequenceNumber") or "")
        version = int(_text(si, "tsl:TSLVersionIdentifier") or "")
    except ValueError:
        raise TrustListError("bad_sequence_number") from None
    issued = _dt(_text(si, "tsl:ListIssueDateTime"))
    if issued is None:
        raise TrustListError("no_issue_date")
    pointers: list[Pointer] = []
    for ptr in si.findall("tsl:PointersToOtherTSL/tsl:OtherTSLPointer", NS):
        certs: dict[str, bytes] = {}
        for sdi in ptr.findall("tsl:ServiceDigitalIdentities/tsl:ServiceDigitalIdentity", NS):
            for b64 in _digital_ids(sdi)["certificates"]:
                der = base64.b64decode(b64)
                certs[cert_sha256(der)] = der
        info = ptr.find("tsl:AdditionalInformation", NS)
        territory = mime = None
        if info is not None:
            for other in info.findall("tsl:OtherInformation", NS):
                territory = territory or _text(other, "tsl:SchemeTerritory")
                mime = mime or _text(other, "tslx:MimeType")
        pointers.append(
            Pointer(
                territory=territory or "",
                location=_text(ptr, "tsl:TSLLocation") or "",
                mime_type=mime,
                certificates=certs,
            )
        )
    return SchemeInfo(
        territory=_text(si, "tsl:SchemeTerritory") or "",
        sequence_number=seq,
        tsl_type=_text(si, "tsl:TSLType") or "",
        version=version,
        issued_at=issued,
        next_update=_dt(_text(si, "tsl:NextUpdate/tsl:dateTime")),
        operator=_pick(_names(si, "tsl:SchemeOperatorName/tsl:Name")),
        pointers=pointers,
        scheme_uris=[
            u.text.strip() for u in si.findall("tsl:SchemeInformationURI/tsl:URI", NS) if u.text
        ],
    )


# --- services ------------------------------------------------------------------------------


def _extensions(el: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"additional": [], "qualifiers": [], "taken_over_by": None}
    if el is None:
        return out
    for ext in el.findall("tsl:Extension", NS):
        for uri in ext.findall("tsl:AdditionalServiceInformation/tsl:URI", NS):
            if uri.text:
                out["additional"].append(uri.text.strip())
        for q in ext.iterfind(".//ecc:Qualifier", NS):
            if q.get("uri"):
                out["qualifiers"].append(q.get("uri"))
        if ext.find("tsl:TakenOverBy", NS) is not None:
            out["taken_over_by"] = _pick(_names(ext, "tsl:TakenOverBy/tsl:TSPName/tsl:Name"))
    out["additional"] = sorted(set(out["additional"]))
    out["qualifiers"] = sorted(set(out["qualifiers"]))
    return out


def _status_entry(el: Any) -> dict[str, Any]:
    start = _dt(_text(el, "tsl:StatusStartingTime"))
    return {
        "type": _text(el, "tsl:ServiceTypeIdentifier"),
        "name": _pick(_names(el, "tsl:ServiceName/tsl:Name")),
        "status": _text(el, "tsl:ServiceStatus"),
        "from": start.isoformat() if start else None,
        "extensions": _extensions(el.find("tsl:ServiceInformationExtensions", NS)),
    }


def services(root: Any) -> list[dict[str, Any]]:
    """Every service of every provider, with its status history (newest first)."""
    out: list[dict[str, Any]] = []
    for tsp in root.findall("tsl:TrustServiceProviderList/tsl:TrustServiceProvider", NS):
        info = tsp.find("tsl:TSPInformation", NS)
        tsp_name = _pick(_names(info, "tsl:TSPName/tsl:Name"))
        trade = sorted(set(_names(info, "tsl:TSPTradeName/tsl:Name").values()))
        for svc in tsp.findall("tsl:TSPServices/tsl:TSPService", NS):
            current = svc.find("tsl:ServiceInformation", NS)
            if current is None:
                continue
            entry = _status_entry(current)
            ids = _digital_ids(current.find("tsl:ServiceDigitalIdentity", NS))
            history = [
                _status_entry(h)
                for h in svc.findall("tsl:ServiceHistory/tsl:ServiceHistoryInstance", NS)
            ]
            history.sort(key=lambda h: h["from"] or "", reverse=True)
            cert_hashes, cert_subjects = [], []
            for b64 in ids["certificates"]:
                der = base64.b64decode(b64)
                cert_hashes.append(cert_sha256(der))
                try:
                    cert_subjects.append(
                        x509.load_der_x509_certificate(der).subject.rfc4514_string()
                    )
                except ValueError:
                    cert_subjects.append("")
            out.append(
                {
                    "tsp_name": tsp_name,
                    "tsp_trade_names": trade,
                    "service_type": entry["type"],
                    "service_name": entry["name"],
                    "status": entry["status"],
                    "status_from": entry["from"],
                    "additional": entry["extensions"]["additional"],
                    "qualifiers": entry["extensions"]["qualifiers"],
                    "certificates": ids["certificates"],
                    "certificate_sha256": cert_hashes,
                    "certificate_subjects": cert_subjects,
                    "subject_names": ids["subjects"],
                    "skis": ids["skis"],
                    "history": history,
                }
            )
    return out


def status_at(service: dict[str, Any], moment: datetime) -> dict[str, Any] | None:
    """The status entry (current or historical) in force at ``moment``."""
    entries = [
        {
            "type": service["service_type"],
            "status": service["status"],
            "from": service["status_from"],
            "additional": service["additional"],
            "qualifiers": service["qualifiers"],
        }
    ] + [
        {
            "type": h["type"],
            "status": h["status"],
            "from": h["from"],
            "additional": h["extensions"]["additional"],
            "qualifiers": h["extensions"]["qualifiers"],
        }
        for h in service["history"]
    ]
    entries = [e for e in entries if e["from"]]
    entries.sort(key=lambda e: e["from"], reverse=True)
    for e in entries:
        if _dt(e["from"]) <= moment:  # type: ignore[operator]
            return e
    return None


def qualified_status_at(
    service: dict[str, Any], moment: datetime, *, for_signatures: bool = True
) -> dict[str, Any]:
    """Whether a CA/QC service issued qualified certificates for electronic signatures at
    ``moment``: its type is CA/QC, its status then was ``granted`` (or a pre-eIDAS
    qualified status before 1.7.2016) and, when the list says what the certificates are
    for (``ForeSignatures`` / ``ForeSeals``), it says signatures."""
    entry = status_at(service, moment)
    out: dict[str, Any] = {"qualified": False, "entry": entry}
    if entry is None:
        out["reason"] = "no_status_at_moment"
        return out
    if entry["type"] != CA_QC:
        out["reason"] = "not_ca_qc"
        return out
    ok_status = entry["status"] == GRANTED or (
        moment < EIDAS_START and entry["status"] in PRE_EIDAS_QUALIFIED
    )
    if not ok_status:
        out["reason"] = "status_not_granted"
        return out
    usage = {FOR_ESIGNATURES, FOR_ESEALS} & set(entry["additional"])
    if for_signatures and usage and FOR_ESIGNATURES not in usage:
        out["reason"] = "not_for_esignatures"
        return out
    out["qualified"] = True
    out["reason"] = "granted"
    return out
