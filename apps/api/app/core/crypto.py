"""Field-level encryption for sensitive values stored in the database (e.g. TOTP secrets)."""

from __future__ import annotations

import base64
import hashlib
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import get_settings


@lru_cache
def _fernet() -> Fernet:
    raw = get_settings().encryption_key.get_secret_value()
    try:
        key = raw.encode()
        Fernet(key)  # validates format
    except (ValueError, TypeError):
        # Development only: derive a valid key from a placeholder string.
        # Production validation in Settings rejects the placeholder.
        key = base64.urlsafe_b64encode(hashlib.sha256(raw.encode()).digest())
    return Fernet(key)


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken as exc:  # pragma: no cover - indicates key rotation/misconfig
        raise ValueError("Unable to decrypt value") from exc
