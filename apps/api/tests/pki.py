"""A throw-away PKI for signature-validation tests (Sprint 06.1, R24). Tests only.

Builds, in memory: a root CA (the "trust anchor"), a signer certificate with or without
the ETSI QCStatements (QcCompliance, QcSSCD), a time-stamping authority and an empty
CRL, and signs PDFs with pyHanko (PAdES, with a timestamp). Nothing here is a real
certificate or a real trust service; no key leaves the test process.
"""

from __future__ import annotations

import base64
import io
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from asn1crypto import keys as asn1_keys
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

QC_STATEMENTS = x509.ObjectIdentifier("1.3.6.1.5.5.7.1.3")


def _der_oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(reversed(chunk))
    return b"\x06" + bytes([len(body)]) + body


def _seq(content: bytes) -> bytes:
    assert len(content) < 128
    return b"\x30" + bytes([len(content)]) + content


def qc_statements_der(oids: list[str]) -> bytes:
    return _seq(b"".join(_seq(_der_oid(o)) for o in oids))


def _name(cn: str, serial_number: str | None = None) -> x509.Name:
    attrs = [
        x509.NameAttribute(NameOID.COUNTRY_NAME, "RO"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CyberAudit Test PKI"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ]
    if serial_number:
        attrs.append(x509.NameAttribute(NameOID.SERIAL_NUMBER, serial_number))
    return x509.Name(attrs)


@dataclass
class Issued:
    key: Any
    cert: x509.Certificate

    @property
    def pem(self) -> str:
        return self.cert.public_bytes(serialization.Encoding.PEM).decode()

    @property
    def asn1(self) -> Any:
        return asn1_x509.Certificate.load(self.cert.public_bytes(serialization.Encoding.DER))

    @property
    def asn1_key(self) -> Any:
        return asn1_keys.PrivateKeyInfo.load(
            self.key.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )


def _issue(
    cn: str,
    issuer: Issued | None,
    *,
    ca: bool,
    eku: list[x509.ObjectIdentifier] | None = None,
    qc: list[str] | None = None,
    not_before: datetime | None = None,
    days: int = 365,
    rsa_key: bool = False,
    serial_number: str | None = None,
) -> Issued:
    key: Any = (
        rsa.generate_private_key(public_exponent=65537, key_size=3072)
        if rsa_key
        else ec.generate_private_key(ec.SECP384R1())
    )
    now = not_before or datetime.now(UTC) - timedelta(days=1)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn, serial_number))
        .issuer_name(issuer.cert.subject if issuer else _name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not ca,
                content_commitment=not ca,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
    )
    if issuer:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()), False
        )
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=True)
    if issuer and not ca:
        # Where the CRL is published; tests hand the CRL to the validator offline.
        builder = builder.add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        full_name=[
                            x509.UniformResourceIdentifier("http://crl.test.invalid/root.crl")
                        ],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]
            ),
            critical=False,
        )
    if qc:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(QC_STATEMENTS, qc_statements_der(qc)), critical=False
        )
    cert = builder.sign((issuer or Issued(key, None)).key, hashes.SHA384())  # type: ignore[arg-type]
    return Issued(key, cert)


@dataclass
class TestPki:
    root: Issued
    signer: Issued
    tsa: Issued
    crl_der: bytes
    intermediate: Issued | None = None
    ship_intermediate: bool = True

    def anchors_json(self, *, qualified: bool = True) -> dict[str, Any]:
        return {
            "intermediates": (
                [self.intermediate.pem]
                if self.intermediate is not None and self.ship_intermediate
                else []
            ),
            "anchors": [
                {
                    "pem": self.root.pem,
                    "qualified": qualified,
                    "source": "test PKI (not a trusted list)",
                    "retrieved_at": datetime.now(UTC).isoformat(),
                }
            ],
            "crls": [base64.b64encode(self.crl_der).decode()],
        }

    def sign_pdf(
        self,
        pdf: bytes,
        *,
        signer: Issued | None = None,
        box: tuple[int, int, int, int] | None = None,
        change: Any = None,
    ) -> bytes:
        """``box``: where a visible signature is drawn, on the first page. ``change``: called
        with the writer before signing, to alter what is signed (attacks)."""
        from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
        from pyhanko.sign import signers
        from pyhanko.sign.fields import SigFieldSpec
        from pyhanko.sign.timestamps.dummy_client import DummyTimeStamper
        from pyhanko_certvalidator.registry import SimpleCertificateStore

        who = signer or self.signer
        chain = [self.root.asn1]
        if self.intermediate is not None and self.ship_intermediate:
            chain.append(self.intermediate.asn1)
        store = SimpleCertificateStore.from_certs(chain)
        simple = signers.SimpleSigner(
            signing_cert=who.asn1, signing_key=who.asn1_key, cert_registry=store
        )
        stamper = DummyTimeStamper(tsa_cert=self.tsa.asn1, tsa_key=self.tsa.asn1_key)
        writer = IncrementalPdfFileWriter(io.BytesIO(pdf), strict=False)
        if change is not None:
            change(writer)
        out = io.BytesIO()
        signers.sign_pdf(
            writer,
            signers.PdfSignatureMetadata(field_name="Signature1", md_algorithm="sha256"),
            signer=simple,
            timestamper=stamper,
            new_field_spec=SigFieldSpec("Signature1", box=box) if box else None,
            output=out,
        )
        return out.getvalue()


QC_ALL = ["0.4.0.1862.1.1", "0.4.0.1862.1.4"]


def build(
    *,
    qc: list[str] | None = None,
    revoke_signer: bool = False,
    serial_number: str | None = "PNORO-1900101000000",
    expired_signer: bool = False,
    untrusted_tsa: bool = False,
    intermediate: bool = False,
    ship_intermediate: bool = True,
) -> TestPki:
    """A throw-away PKI. Options produce the failure cases of Sprint 06.2 §3: an expired
    signer certificate, a time-stamping authority outside the trusted chain, a chain
    with an intermediate CA that is not provided (incomplete chain)."""
    root = _issue("Test Root CA", None, ca=True, days=3650)
    inter = _issue("Test Issuing CA", root, ca=True, days=1800) if intermediate else None
    signer = _issue(
        "Test Signer",
        inter or root,
        ca=False,
        qc=QC_ALL if qc is None else qc,
        serial_number=serial_number,
        not_before=(datetime.now(UTC) - timedelta(days=40)) if expired_signer else None,
        days=30 if expired_signer else 365,
    )
    # pyHanko's test time-stamping authority supports RSA keys only.
    tsa_issuer = _issue("Other Root CA", None, ca=True, days=3650) if untrusted_tsa else root
    tsa = _issue(
        "Test TSA", tsa_issuer, ca=False, eku=[ExtendedKeyUsageOID.TIME_STAMPING], rsa_key=True
    )
    now = datetime.now(UTC)
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(root.cert.subject)
        .last_update(now - timedelta(hours=1))
        .next_update(now + timedelta(days=7))
        .add_extension(x509.CRLNumber(1), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root.key.public_key()), False
        )
    )
    if revoke_signer:
        crl = crl.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(signer.cert.serial_number)
            .revocation_date(now - timedelta(minutes=30))
            .build()
        )
    crl_der = crl.sign(root.key, hashes.SHA384()).public_bytes(serialization.Encoding.DER)
    return TestPki(
        root=root,
        signer=signer,
        tsa=tsa,
        crl_der=crl_der,
        intermediate=inter,
        ship_intermediate=ship_intermediate,
    )
