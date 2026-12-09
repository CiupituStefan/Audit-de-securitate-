"""Certificate renewal timing."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from cyberaudit_agent.runner import certificate_due


def _cert(tmp_path: Path, start: datetime, days: int) -> Path:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "agent.crt"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


def test_certificate_due_after_two_thirds_of_lifetime(tmp_path: Path) -> None:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    path = _cert(tmp_path, start, 30)
    assert not certificate_due(path, start + timedelta(days=1))
    assert not certificate_due(path, start + timedelta(days=19))
    assert certificate_due(path, start + timedelta(days=21))
    assert certificate_due(path, start + timedelta(days=31))  # expired: still try
