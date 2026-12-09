"""Cryptographic signing of technical task envelopes (Sprint 04).

Every task handed to an executor is a canonical-JSON payload signed with Ed25519. The
executor verifies the signature with the public key it pinned at enrolment, plus the
issuer, expiry, nonce, organisation, destination and profile, before doing anything.
The payload contains only JSON strings, integers, booleans, lists and objects (no
floats) so the canonical form is unambiguous across implementations.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets
from functools import lru_cache
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.core.config import _DEV_PLACEHOLDER, get_settings

logger = logging.getLogger("cyberaudit.technical")

ISSUER = "cyberaudit-pro"
ENVELOPE_VERSION = 1
ALGORITHM = "Ed25519"


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def payload_sha256(payload: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(payload))


def new_nonce() -> str:
    """Single-use task nonce (unique in the database, remembered by the executor)."""
    return secrets.token_hex(16)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode()


@lru_cache
def signing_key() -> Ed25519PrivateKey:
    settings = get_settings()
    raw = settings.task_signing_key.get_secret_value()
    if raw == _DEV_PLACEHOLDER:
        # Development/test only (production refuses to start without a real key).
        logger.warning("Using the insecure development task-signing key")
        seed = hashlib.sha256(b"cyberaudit-insecure-dev-task-signing-key").digest()
    else:
        seed = base64.urlsafe_b64decode(raw.encode())
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key_b64() -> str:
    pub = signing_key().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return _b64(pub)


def public_keys() -> dict[str, str]:
    """Key id -> raw public key (base64) that executors must pin."""
    return {get_settings().task_signing_key_id: public_key_b64()}


def sign_payload(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": ENVELOPE_VERSION,
        "alg": ALGORITHM,
        "key_id": get_settings().task_signing_key_id,
        "payload": payload,
        "signature": _b64(signing_key().sign(canonical_json(payload))),
    }


def verify_envelope(envelope: dict[str, Any], keys: dict[str, str]) -> bool:
    """Reference verifier (the executors implement the same check independently)."""
    try:
        raw = keys[envelope["key_id"]]
        public = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(raw))
        public.verify(
            base64.urlsafe_b64decode(envelope["signature"]), canonical_json(envelope["payload"])
        )
    except (KeyError, ValueError, TypeError, InvalidSignature):
        return False
    return envelope.get("alg") == ALGORITHM and envelope.get("version") == ENVELOPE_VERSION
