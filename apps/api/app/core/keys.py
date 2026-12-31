"""Key material of the technical engine: validation and the key-provider boundary.

Sprint 04.2. Two concerns live here:

1. ``validate_production_key_material``: checks run at start-up in staging/production
   (called from ``Settings``). They complement the format checks with what a format
   check cannot see: the *publicly known* development keys (their derivation is in
   this repository), a CA key that does not match its certificate, an expired or
   non-CA certificate, and one secret reused for several purposes. Error messages
   name the setting, never its value.

2. ``KeyProvider``: the boundary every signing operation goes through (task envelopes,
   agent certificates). Only ``LocalKeyProvider`` exists: keys are read from the
   process environment, i.e. from the secret manager that injects them. **No KMS or
   HSM integration is implemented.** ``CA_KEY_PROVIDER=kms|hsm`` is refused at
   start-up rather than silently falling back to local keys. A future provider must
   implement the same four methods without ever exporting the private keys.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime
from functools import lru_cache
from typing import TYPE_CHECKING, Protocol

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

if TYPE_CHECKING:
    from app.core.config import Settings

# Seeds/derivations of the deterministic development keys (public by design).
DEV_TASK_SEED = hashlib.sha256(b"cyberaudit-insecure-dev-task-signing-key").digest()
DEV_CA_SECRET = int.from_bytes(hashlib.sha256(b"cyberaudit-insecure-dev-agent-ca").digest())

IMPLEMENTED_PROVIDERS = ("local",)


class KeyMaterialError(ValueError):
    """Unusable key material. The message names the setting, never the value."""


def _decode_seed(value: str) -> bytes | None:
    try:
        raw = base64.urlsafe_b64decode(value.encode())
    except (ValueError, TypeError):
        return None
    return raw if len(raw) == 32 else None


def validate_production_key_material(settings: Settings, now: datetime | None = None) -> None:
    """Raise ``KeyMaterialError`` when staging/production key material is unsafe."""
    now = now or datetime.now(UTC)
    if settings.key_provider not in IMPLEMENTED_PROVIDERS:
        raise KeyMaterialError(
            f"CA_KEY_PROVIDER={settings.key_provider} is not implemented (only 'local')"
        )
    seed = _decode_seed(settings.task_signing_key.get_secret_value())
    if seed is None:
        raise KeyMaterialError("CA_TASK_SIGNING_KEY must be a urlsafe base64 32-byte seed")
    if seed == DEV_TASK_SEED:
        raise KeyMaterialError("CA_TASK_SIGNING_KEY is the public development key")

    try:
        ca_key = serialization.load_pem_private_key(
            settings.agent_ca_key.get_secret_value().encode(), password=None
        )
        ca_cert = x509.load_pem_x509_certificate(settings.agent_ca_certificate.encode())
    except (ValueError, TypeError):
        raise KeyMaterialError("CA_AGENT_CA_KEY / CA_AGENT_CA_CERTIFICATE cannot be read") from None
    if not isinstance(ca_key, ec.EllipticCurvePrivateKey):
        raise KeyMaterialError("CA_AGENT_CA_KEY must be an EC private key")
    if ca_key.private_numbers().private_value == DEV_CA_SECRET:
        raise KeyMaterialError("CA_AGENT_CA_KEY is the public development CA key")
    if ca_key.public_key().public_numbers() != _ec_public(ca_cert).public_numbers():
        raise KeyMaterialError("CA_AGENT_CA_KEY does not match CA_AGENT_CA_CERTIFICATE")
    try:
        basic = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        basic = None
    if basic is None or not basic.ca:
        raise KeyMaterialError("CA_AGENT_CA_CERTIFICATE is not a CA certificate")
    if not (ca_cert.not_valid_before_utc <= now < ca_cert.not_valid_after_utc):
        raise KeyMaterialError("CA_AGENT_CA_CERTIFICATE is expired or not yet valid")

    # One secret, one purpose: a leak of one must not compromise another.
    secrets = {
        "CA_ENCRYPTION_KEY": settings.encryption_key.get_secret_value(),
        "CA_STORAGE_ENCRYPTION_KEY": settings.storage_encryption_key.get_secret_value(),
        "CA_TASK_SIGNING_KEY": settings.task_signing_key.get_secret_value(),
        "CA_AGENT_GATEWAY_SECRET": settings.agent_gateway_secret.get_secret_value(),
    }
    for i, previous in enumerate(settings.encryption_previous_key_list, start=1):
        secrets[f"CA_ENCRYPTION_PREVIOUS_KEYS (no. {i})"] = previous
    for kid, previous in settings.storage_previous_key_map().items():
        secrets[f"CA_STORAGE_PREVIOUS_KEYS ({kid})"] = previous
    seen: dict[str, str] = {}
    for name, value in secrets.items():
        if value in seen:
            raise KeyMaterialError(f"{name} reuses the value of {seen[value]}")
        seen[value] = name


def _ec_public(cert: x509.Certificate) -> ec.EllipticCurvePublicKey:
    public = cert.public_key()
    if not isinstance(public, ec.EllipticCurvePublicKey):
        raise KeyMaterialError("CA_AGENT_CA_CERTIFICATE must carry an EC public key")
    return public


def public_fingerprints(settings: Settings) -> dict[str, str]:
    """Non-secret fingerprints to compare environments (staging must differ from
    production). SHA-256 of the *public* keys only."""
    provider = get_key_provider()
    ca_der = provider.ca_certificate().public_bytes(Encoding.DER)
    return {
        "task_signing_key_id": provider.task_key_id(),
        "task_signing_public_sha256": hashlib.sha256(provider.task_public_key_raw()).hexdigest(),
        "agent_ca_certificate_sha256": hashlib.sha256(ca_der).hexdigest(),
        "environment": settings.environment,
    }


class KeyProvider(Protocol):
    """What the platform needs from its key store. Private keys never leave it."""

    def task_key_id(self) -> str: ...

    def task_public_key_raw(self) -> bytes: ...

    def sign_task(self, message: bytes) -> bytes: ...

    def ca_certificate(self) -> x509.Certificate: ...

    def sign_certificate(self, builder: x509.CertificateBuilder) -> x509.Certificate: ...


class LocalKeyProvider:
    """Keys from the process environment (secret manager). Not an HSM."""

    def __init__(
        self,
        task_key: Ed25519PrivateKey,
        key_id: str,
        ca_key: ec.EllipticCurvePrivateKey,
        ca_cert: x509.Certificate,
    ) -> None:
        self._task_key = task_key
        self._key_id = key_id
        self._ca_key = ca_key
        self._ca_cert = ca_cert

    def task_key_id(self) -> str:
        return self._key_id

    def task_public_key_raw(self) -> bytes:
        return self._task_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def sign_task(self, message: bytes) -> bytes:
        return self._task_key.sign(message)

    def ca_certificate(self) -> x509.Certificate:
        return self._ca_cert

    def sign_certificate(self, builder: x509.CertificateBuilder) -> x509.Certificate:
        return builder.sign(self._ca_key, hashes.SHA256())

    def __repr__(self) -> str:  # never print key material
        return f"LocalKeyProvider(key_id={self._key_id!r})"


@lru_cache
def get_key_provider() -> KeyProvider:
    from app.core import task_signing
    from app.core.config import get_settings
    from app.services.technical import pki

    settings = get_settings()
    if settings.key_provider not in IMPLEMENTED_PROVIDERS:
        raise KeyMaterialError(f"CA_KEY_PROVIDER={settings.key_provider} is not implemented")
    ca_key, ca_cert = pki.ca()
    return LocalKeyProvider(
        task_signing.signing_key(), settings.task_signing_key_id, ca_key, ca_cert
    )
