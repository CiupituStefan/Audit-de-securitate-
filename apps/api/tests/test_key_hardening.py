"""Sprint 04.2 — key and certificate hardening.

* the public development keys are refused in staging/production even when they are
  supplied in the right format (their derivation is in this repository);
* CA key/certificate must match, be a CA and be valid; secrets are not reused;
* KMS/HSM providers are reserved names, refused instead of silently using local keys;
* configuration errors never echo secret values;
* key files are created 0600 in a private directory; a loose directory is refused;
* agent certificates never outlive the CA; rotation / revocation / expiry are covered
  in test_technical.py and test_technical_verification.py.
"""

from __future__ import annotations

import base64
import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from pydantic import ValidationError

from app.core import keys
from app.core.config import Settings
from app.services.technical import pki
from tests.test_security_primitives import _CA_CERT, _CA_KEY, _prod_settings


@pytest.fixture(autouse=True)
def _real_report_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests build Settings for development and production. tests/conftest.py puts
    test-only report settings in the process environment (Sprint 06.1), which those
    environments rightly refuse; use the real defaults instead."""
    monkeypatch.setenv("CA_REPORT_PDFA_VALIDATION", "verapdf")
    monkeypatch.setenv("CA_REPORT_RENDER_MODE", "worker")
    monkeypatch.setenv("CA_DISPOSAL_MODE", "worker")
    monkeypatch.setenv("CA_DATA_EXPORT_MODE", "worker")
    monkeypatch.setenv("CA_REPORT_RENDER_ISOLATION", "subprocess")


def _pem_key(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


def _cert(
    key: ec.EllipticCurvePrivateKey, *, ca: bool = True, start_days: int = -1, days: int = 30
) -> str:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=start_days))
        .not_valid_after(now + timedelta(days=start_days + days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _dev_ca_pem() -> tuple[str, str]:
    key, cert = pki._build_dev_ca()
    return _pem_key(key), cert.public_bytes(serialization.Encoding.PEM).decode()


OTHER_KEY = ec.generate_private_key(ec.SECP256R1())
SHARED = Fernet.generate_key().decode()  # valid for both Fernet and 32-byte settings


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        (
            {"task_signing_key": base64.urlsafe_b64encode(keys.DEV_TASK_SEED).decode()},
            "public development key",
        ),
        (
            dict(zip(("agent_ca_key", "agent_ca_certificate"), _dev_ca_pem(), strict=True)),
            "development CA",
        ),
        ({"agent_ca_key": _pem_key(OTHER_KEY)}, "does not match"),
        (
            {
                "agent_ca_key": _pem_key(OTHER_KEY),
                "agent_ca_certificate": _cert(OTHER_KEY, ca=False),
            },
            "not a CA certificate",
        ),
        (
            {
                "agent_ca_key": _pem_key(OTHER_KEY),
                "agent_ca_certificate": _cert(OTHER_KEY, start_days=-60),
            },
            "expired",
        ),
        (
            {
                "agent_ca_certificate": (
                    "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----"
                )
            },
            "cannot be read",
        ),
        ({"encryption_key": SHARED, "storage_encryption_key": SHARED}, "reuses the value"),
        ({"storage_encryption_key": SHARED, "task_signing_key": SHARED}, "reuses the value"),
    ],
)
def test_production_refuses_unsafe_key_material(overrides: dict[str, str], message: str) -> None:
    with pytest.raises(ValidationError) as exc:
        _prod_settings(**overrides)
    text = str(exc.value)
    assert message in text, text
    # The value itself is never echoed (pydantic would print the raw input otherwise).
    for value in overrides.values():
        for chunk in (value[:16], value[-16:], value.strip()[-24:-8]):
            assert chunk not in text


def test_secure_configuration_still_accepted() -> None:
    s = _prod_settings()
    assert s.key_provider == "local"
    keys.validate_production_key_material(s)


@pytest.mark.parametrize("environment", ["development", "test", "production"])
@pytest.mark.parametrize("provider", ["kms", "hsm"])
def test_kms_and_hsm_are_not_pretended(environment: str, provider: str) -> None:
    with pytest.raises(ValidationError, match="not implemented"):
        if environment == "production":
            _prod_settings(key_provider=provider)
        else:
            Settings(environment=environment, key_provider=provider)  # type: ignore[arg-type]


def test_configuration_errors_never_echo_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression (found in 04.2): pydantic printed a truncated input dict whose tail
    was the last secret in the environment."""
    secret = "S3cr3t-gateway-value-that-must-not-leak-" + "x" * 10
    monkeypatch.setenv("CA_ENVIRONMENT", "production")
    monkeypatch.setenv("CA_ENCRYPTION_KEY", "not-a-fernet-key-but-secret-anyway")
    monkeypatch.setenv("CA_AGENT_GATEWAY_SECRET", secret)
    with pytest.raises(ValidationError) as exc:
        Settings()
    text = str(exc.value)
    assert "input_value" not in text
    for chunk in ("not-a-fernet", "secret-anyway", secret[-20:], secret[:12]):
        assert chunk not in text


def test_public_fingerprints_contain_no_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core.config import get_settings

    s = get_settings()
    fp = keys.public_fingerprints(s)
    assert set(fp) == {
        "task_signing_key_id",
        "task_signing_public_sha256",
        "agent_ca_certificate_sha256",
        "environment",
    }
    blob = repr(fp) + repr(keys.get_key_provider())
    assert "PRIVATE" not in blob and s.task_signing_key.get_secret_value() not in blob


def test_keys_init_writes_private_files_and_refuses_a_loose_directory(tmp_path: Path) -> None:
    from app import cli

    out = tmp_path / "keys"
    cli.technical_keys_init(str(out))
    assert stat.S_IMODE(out.stat().st_mode) == 0o700
    names = sorted(p.name for p in out.iterdir())
    assert names == [
        "agent_ca_cert.pem",
        "agent_ca_key.pem",
        "agent_gateway_secret",
        "task_signing_key",
    ]
    for p in out.iterdir():
        assert stat.S_IMODE(p.stat().st_mode) == 0o600, p
    # The generated material passes the production checks.
    s = _prod_settings(
        task_signing_key=(out / "task_signing_key").read_text(),
        agent_ca_key=(out / "agent_ca_key.pem").read_text(),
        agent_ca_certificate=(out / "agent_ca_cert.pem").read_text(),
        agent_gateway_secret=(out / "agent_gateway_secret").read_text(),
    )
    assert s.environment == "production"
    # Never overwritten.
    with pytest.raises(SystemExit):
        cli.technical_keys_init(str(out))
    # A pre-existing group/world-accessible directory is refused (keys never written).
    loose = tmp_path / "loose"
    loose.mkdir()
    os.chmod(loose, 0o755)  # noqa: S103 - the insecure mode is what is being tested
    with pytest.raises(SystemExit):
        cli.technical_keys_init(str(loose))
    assert list(loose.iterdir()) == []
    # A symlink to a private directory is refused too.
    link = tmp_path / "link"
    link.symlink_to(out)
    with pytest.raises(SystemExit):
        cli.technical_keys_init(str(link))


def test_agent_certificates_never_outlive_the_ca(monkeypatch: pytest.MonkeyPatch) -> None:
    import uuid

    from cryptography.hazmat.primitives.asymmetric import ec as _ec

    agent_key = _ec.generate_private_key(_ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a")]))
        .sign(agent_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )
    ca_end = keys.get_key_provider().ca_certificate().not_valid_after_utc
    # Ten days before the CA expires: the certificate is cut at the CA's expiry.
    monkeypatch.setattr(pki, "utcnow", lambda: ca_end - timedelta(days=10))
    cert = pki.issue_certificate(csr, uuid.uuid4())
    assert cert.not_after == ca_end
    # After the CA expired: nothing is issued.
    monkeypatch.setattr(pki, "utcnow", lambda: ca_end + timedelta(seconds=1))
    with pytest.raises(pki.PkiError, match="ca_expired"):
        pki.issue_certificate(csr, uuid.uuid4())


def test_existing_production_fixture_keys_are_distinct() -> None:
    assert _CA_KEY != _CA_CERT


@pytest.mark.parametrize("environment", ["development", "test", "production"])
def test_greenbone_flag_cannot_be_enabled(environment: str) -> None:
    """Greenbone is INCOMPLETE: the flag is refused rather than silently ignored."""
    with pytest.raises(ValidationError, match="Greenbone integration is not implemented"):
        if environment == "production":
            _prod_settings(greenbone_enabled=True)
        else:
            Settings(environment=environment, greenbone_enabled=True)  # type: ignore[arg-type]
