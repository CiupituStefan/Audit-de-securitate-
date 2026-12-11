"""Tests only: synthetic ETSI TS 119 612 trusted lists signed with throw-away keys.

They exercise the trusted-list service the way the real lists do (enveloped XML
signature, scheme information, pointers, services with history), without network.
The real LOTL and Romanian list are tested separately from recorded copies
(``tests/fixtures/trust``).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from lxml import etree

TSL = "http://uri.etsi.org/02231/v2#"
TSLX = "http://uri.etsi.org/02231/v2/additionaltypes#"
ECC = "http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#"
STATUS = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/"
LOTL_TYPE = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists"
TL_TYPE = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric"


@dataclass
class Signer:
    key: rsa.RSAPrivateKey
    cert: x509.Certificate

    @property
    def der(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.DER)

    @property
    def pem(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.PEM)


def make_signer(cn: str) -> Signer:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(UTC) - timedelta(days=1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=365))
        .sign(key, hashes.SHA384())
    )
    return Signer(key, cert)


@dataclass
class Service:
    name: str
    type: str
    status: str  # last path segment, e.g. "granted"
    since: datetime
    cert_der: bytes | None = None
    additional: list[str] = field(default_factory=list)
    history: list[tuple[str, datetime]] = field(default_factory=list)  # (status, since)


def _sub(parent: etree._Element, tag: str, text: str | None = None, **attrs: str) -> etree._Element:
    el = etree.SubElement(parent, f"{{{TSL}}}{tag}", **attrs)
    if text is not None:
        el.text = text
    return el


def _name(parent: etree._Element, tag: str, text: str) -> None:
    holder = _sub(parent, tag)
    n = _sub(holder, "Name", text)
    n.set("{http://www.w3.org/XML/1998/namespace}lang", "en")


def build_list(
    *,
    territory: str,
    sequence: int,
    issued: datetime,
    next_update: datetime | None,
    tsl_type: str,
    pointers: list[tuple[str, str, list[bytes]]] | None = None,  # (territory, url, certs)
    services: list[tuple[str, list[Service]]] | None = None,  # (tsp, services)
) -> etree._Element:
    root = etree.Element(f"{{{TSL}}}TrustServiceStatusList", nsmap={None: TSL, "tslx": TSLX})
    root.set("TSLTag", "http://uri.etsi.org/19612/TSLTag")
    si = _sub(root, "SchemeInformation")
    _sub(si, "TSLVersionIdentifier", "5")
    _sub(si, "TSLSequenceNumber", str(sequence))
    _sub(si, "TSLType", tsl_type)
    _name(si, "SchemeOperatorName", f"{territory} scheme operator (test)")
    _sub(si, "SchemeTerritory", territory)
    if pointers:
        pts = _sub(si, "PointersToOtherTSL")
        for terr, url, certs in pointers:
            ptr = _sub(pts, "OtherTSLPointer")
            sdis = _sub(ptr, "ServiceDigitalIdentities")
            sdi = _sub(sdis, "ServiceDigitalIdentity")
            for der in certs:
                did = _sub(sdi, "DigitalId")
                _sub(did, "X509Certificate", base64.b64encode(der).decode())
            _sub(ptr, "TSLLocation", url)
            info = _sub(ptr, "AdditionalInformation")
            o1 = _sub(info, "OtherInformation")
            _sub(o1, "SchemeTerritory", terr)
            o2 = _sub(info, "OtherInformation")
            mt = etree.SubElement(o2, f"{{{TSLX}}}MimeType")
            mt.text = "application/vnd.etsi.tsl+xml"
    _sub(si, "ListIssueDateTime", issued.strftime("%Y-%m-%dT%H:%M:%SZ"))
    nu = _sub(si, "NextUpdate")
    if next_update is not None:
        _sub(nu, "dateTime", next_update.strftime("%Y-%m-%dT%H:%M:%SZ"))
    if services:
        tspl = _sub(root, "TrustServiceProviderList")
        for tsp_name, svcs in services:
            tsp = _sub(tspl, "TrustServiceProvider")
            info = _sub(tsp, "TSPInformation")
            _name(info, "TSPName", tsp_name)
            tsvcs = _sub(tsp, "TSPServices")
            for svc in svcs:
                ts = _sub(tsvcs, "TSPService")
                si2 = _sub(ts, "ServiceInformation")
                _sub(si2, "ServiceTypeIdentifier", svc.type)
                _name(si2, "ServiceName", svc.name)
                sdi = _sub(si2, "ServiceDigitalIdentity")
                if svc.cert_der:
                    did = _sub(sdi, "DigitalId")
                    _sub(did, "X509Certificate", base64.b64encode(svc.cert_der).decode())
                _sub(si2, "ServiceStatus", STATUS + svc.status)
                _sub(si2, "StatusStartingTime", svc.since.strftime("%Y-%m-%dT%H:%M:%SZ"))
                if svc.additional:
                    exts = _sub(si2, "ServiceInformationExtensions")
                    for uri in svc.additional:
                        ext = _sub(exts, "Extension", Critical="true")
                        asi = _sub(ext, "AdditionalServiceInformation")
                        _sub(asi, "URI", uri)
                if svc.history:
                    hist = _sub(ts, "ServiceHistory")
                    for status, since in svc.history:
                        h = _sub(hist, "ServiceHistoryInstance")
                        _sub(h, "ServiceTypeIdentifier", svc.type)
                        _name(h, "ServiceName", svc.name)
                        _sub(h, "ServiceDigitalIdentity")
                        _sub(h, "ServiceStatus", STATUS + status)
                        _sub(h, "StatusStartingTime", since.strftime("%Y-%m-%dT%H:%M:%SZ"))
                        if svc.additional:
                            exts = _sub(h, "ServiceInformationExtensions")
                            for uri in svc.additional:
                                ext = _sub(exts, "Extension", Critical="true")
                                asi = _sub(ext, "AdditionalServiceInformation")
                                _sub(asi, "URI", uri)
    return root


def sign(root: etree._Element, signer: Signer) -> bytes:
    from signxml.algorithms import CanonicalizationMethod, DigestAlgorithm, SignatureMethod
    from signxml.signer import XMLSigner

    signed = XMLSigner(
        signature_algorithm=SignatureMethod.RSA_SHA384,
        digest_algorithm=DigestAlgorithm.SHA384,
        c14n_algorithm=CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0,
    ).sign(root, key=signer.key, cert=[signer.cert])
    return etree.tostring(signed, xml_declaration=True, encoding="UTF-8")
