"""Internal certificate authority for executors (local agents and cloud scanners).

* The executor generates its private key locally and sends only a CSR; the private key
  never leaves the machine.
* Certificates are short-lived (``CA_AGENT_CERTIFICATE_DAYS``), carry the executor id as
  a URI SAN ``urn:cyberaudit:agent:<uuid>`` and the ``clientAuth`` usage only.
* The API re-verifies every presented certificate cryptographically (issuer signature,
  validity, usage) and checks its serial against the database, so revocation is
  immediate and does not depend on CRL distribution.
* Every agent request is additionally signed with the agent key (proof of possession
  and replay protection, see ``agent_auth``).
"""

from __future__ import annotations

import base64
import hashlib
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import lru_cache

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.core.config import _DEV_PLACEHOLDER, get_settings
from app.core.keys import DEV_CA_SECRET, get_key_provider
from app.db.base import utcnow

logger = logging.getLogger("cyberaudit.technical")

SAN_PREFIX = "urn:cyberaudit:agent:"
ALLOWED_CURVES = (ec.SECP256R1, ec.SECP384R1)


class PkiError(Exception):
    """Certificate or signature rejected (message is a stable reason code)."""


@dataclass(frozen=True)
class AgentCertificate:
    agent_id: uuid.UUID
    serial: str
    not_after: datetime
    public_key: ec.EllipticCurvePublicKey
    pem: str


def _build_dev_ca() -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    logger.warning("Using the insecure development agent CA")
    key = ec.derive_private_key(DEV_CA_SECRET, ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CYBERAUDIT PRO Dev Agent CA")])
    start = datetime(2026, 1, 1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


@lru_cache
def ca() -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    settings = get_settings()
    raw_key = settings.agent_ca_key.get_secret_value()
    if raw_key == _DEV_PLACEHOLDER or not settings.agent_ca_certificate:
        return _build_dev_ca()
    key = serialization.load_pem_private_key(raw_key.encode(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("The agent CA key must be an EC key")
    cert = x509.load_pem_x509_certificate(settings.agent_ca_certificate.encode())
    return key, cert


def ca_certificate_pem() -> str:
    return get_key_provider().ca_certificate().public_bytes(serialization.Encoding.PEM).decode()


def generate_ca(common_name: str = "CYBERAUDIT PRO Agent CA", days: int = 3650) -> tuple[str, str]:
    """Create a new CA key + self-signed certificate (``app.cli agent-ca-init``)."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return key_pem, cert.public_bytes(serialization.Encoding.PEM).decode()


def issue_certificate(csr_pem: str, agent_id: uuid.UUID) -> AgentCertificate:
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode())
    except ValueError:
        raise PkiError("csr_invalid") from None
    if not csr.is_signature_valid:
        raise PkiError("csr_signature_invalid")
    public = csr.public_key()
    if not isinstance(public, ec.EllipticCurvePublicKey) or not isinstance(
        public.curve, ALLOWED_CURVES
    ):
        raise PkiError("csr_key_type")
    provider = get_key_provider()
    ca_cert = provider.ca_certificate()
    now = utcnow()
    not_after = now + timedelta(days=get_settings().agent_certificate_days)
    # Never issue a certificate that outlives the CA (it could not be validated).
    not_after = min(not_after, ca_cert.not_valid_after_utc)
    if not_after <= now:
        raise PkiError("ca_expired")
    builder = (
        x509.CertificateBuilder()
        # Identity comes from the server, never from the CSR subject.
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"agent-{agent_id}")]))
        .issuer_name(ca_cert.subject)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(SAN_PREFIX + str(agent_id))]
            ),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    cert = provider.sign_certificate(builder)
    return AgentCertificate(
        agent_id=agent_id,
        serial=format(cert.serial_number, "x"),
        not_after=not_after,
        public_key=public,
        pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
    )


def verify_certificate(pem: str, now: datetime | None = None) -> AgentCertificate:
    """Validate a client certificate presented through the agent gateway."""
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
    except ValueError:
        raise PkiError("certificate_invalid") from None
    ca_cert = get_key_provider().ca_certificate()
    ca_public = ca_cert.public_key()
    if cert.issuer != ca_cert.subject or not isinstance(ca_public, ec.EllipticCurvePublicKey):
        raise PkiError("certificate_untrusted")
    algorithm = cert.signature_hash_algorithm
    if algorithm is None:
        raise PkiError("certificate_untrusted")
    try:
        ca_public.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(algorithm))
    except InvalidSignature:
        raise PkiError("certificate_untrusted") from None
    now = now or utcnow()
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        raise PkiError("certificate_expired")
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        raise PkiError("certificate_invalid") from None
    if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
        raise PkiError("certificate_invalid")
    uris = [
        u
        for u in san.get_values_for_type(x509.UniformResourceIdentifier)
        if u.startswith(SAN_PREFIX)
    ]
    if len(uris) != 1:
        raise PkiError("certificate_invalid")
    try:
        agent_id = uuid.UUID(uris[0].removeprefix(SAN_PREFIX))
    except ValueError:
        raise PkiError("certificate_invalid") from None
    public = cert.public_key()
    if not isinstance(public, ec.EllipticCurvePublicKey):
        raise PkiError("certificate_invalid")
    return AgentCertificate(
        agent_id=agent_id,
        serial=format(cert.serial_number, "x"),
        not_after=cert.not_valid_after_utc,
        public_key=public,
        pem=pem,
    )


def request_message(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> bytes:
    """What an agent signs for each request (method, path, time, nonce, body hash)."""
    digest = hashlib.sha256(body).hexdigest()
    return f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{digest}".encode()


def verify_request_signature(
    public_key: ec.EllipticCurvePublicKey, message: bytes, signature_b64: str
) -> None:
    try:
        public_key.verify(
            base64.urlsafe_b64decode(signature_b64.encode()), message, ec.ECDSA(hashes.SHA256())
        )
    except (InvalidSignature, ValueError, TypeError):
        raise PkiError("request_signature_invalid") from None
