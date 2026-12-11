"""Report signature providers (Sprint 06).

No qualified electronic signature service is integrated: that component is INCOMPLETE.
This module defines the contract a real provider must implement and one provider for
tests and development only.

Contract (``SignatureProvider``):

* ``sign(artifact_sha256, version_ref)`` receives the SHA-256 of the approved PDF and an
  opaque reference of the report version (no report content, no personal data) and
  returns a ``SignatureResult`` - either a completed signature or a failure code.
* ``verify(artifact_sha256, result)`` checks a stored signature.
* ``qualified`` and ``legal_effect`` describe what the provider really is. Only a
  provider backed by a qualified trust service provider (eIDAS) may report
  ``qualified=True``; none is implemented.

``SandboxSignatureProvider`` signs the hash with an Ed25519 key generated in memory per
process. It is ``qualified=False`` with ``legal_effect="none"``, its certificate is
marked as a sandbox key, and it is refused outside development and test. It never adds
a signature image to the document: the PDF is not modified at all.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.core.config import get_settings


class SignatureUnavailableError(Exception):
    """No usable signature provider is configured."""


@dataclass(frozen=True)
class SignatureResult:
    ok: bool
    signature: str | None = None
    algorithm: str | None = None
    certificate: dict[str, Any] = field(default_factory=dict)
    request_ref: str | None = None
    error_code: str | None = None


class SignatureProvider(Protocol):
    name: str
    version: str
    qualified: bool
    legal_effect: str

    def sign(self, artifact_sha256: str, version_ref: str) -> SignatureResult: ...

    def verify(self, artifact_sha256: str, result: SignatureResult) -> bool: ...


class SandboxSignatureProvider:
    name = "sandbox"
    version = "sandbox-ed25519/1"
    qualified = False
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

    def sign(self, artifact_sha256: str, version_ref: str) -> SignatureResult:
        sig = self._key.sign(self._message(artifact_sha256, version_ref))
        fingerprint = hashlib.sha256(base64.b64decode(self._public)).hexdigest()
        return SignatureResult(
            ok=True,
            signature=base64.b64encode(sig).decode(),
            algorithm="Ed25519",
            certificate={
                "type": "sandbox-key",
                "public_key": self._public,
                "fingerprint_sha256": fingerprint,
                "trusted": False,
                "notice": "Test signature. Not a qualified or advanced electronic signature; "
                "no legal effect.",
            },
            request_ref=version_ref,
        )

    def verify(self, artifact_sha256: str, result: SignatureResult) -> bool:
        if not result.signature or not result.request_ref:
            return False
        try:
            key = Ed25519PublicKey.from_public_bytes(
                base64.b64decode(str(result.certificate.get("public_key", "")))
            )
            key.verify(
                base64.b64decode(result.signature),
                self._message(artifact_sha256, result.request_ref),
            )
        except (InvalidSignature, ValueError):
            return False
        return True


@lru_cache(maxsize=1)
def _sandbox() -> SandboxSignatureProvider:
    return SandboxSignatureProvider()


def get_provider() -> SignatureProvider:
    settings = get_settings()
    if settings.report_signature_provider == "sandbox":
        if not settings.is_dev_like:
            # Also refused at start-up (config validation); checked again here.
            raise SignatureUnavailableError("sandbox signatures are for development/test only")
        return _sandbox()
    raise SignatureUnavailableError("no signature provider is configured")


def provider_status() -> dict[str, Any]:
    """What the UI may say about signing (never claims a capability that is missing)."""
    try:
        p = get_provider()
    except SignatureUnavailableError:
        return {"available": False, "provider": None, "qualified": False, "legal_effect": None}
    return {
        "available": True,
        "provider": p.name,
        "qualified": p.qualified,
        "legal_effect": p.legal_effect,
    }
