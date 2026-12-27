"""Field-level encryption for sensitive values stored in the database (authenticator
secrets, SSO client secrets, PKCE verifiers).

``CA_ENCRYPTION_KEY`` encrypts. ``CA_ENCRYPTION_PREVIOUS_KEYS`` (Sprint 15, optional, comma
separated) can only decrypt, so the key can be replaced while people keep signing in.
``python -m app.cli crypto-reencrypt`` then moves every stored value to the current key.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import get_settings


def _build(raw: str) -> Fernet:
    try:
        return Fernet(raw.encode())  # validates the format
    except (ValueError, TypeError):
        # Development only: derive a valid key from a placeholder string.
        # Production validation in Settings rejects anything that is not a real key.
        return Fernet(base64.urlsafe_b64encode(hashlib.sha256(raw.encode()).digest()))


@dataclass(frozen=True)
class _Keys:
    current: Fernet
    previous: tuple[Fernet, ...]


@lru_cache
def _keys() -> _Keys:
    settings = get_settings()
    return _Keys(
        _build(settings.encryption_key.get_secret_value()),
        tuple(_build(k) for k in settings.encryption_previous_key_list),
    )


def encrypt(value: str) -> str:
    return _keys().current.encrypt(value.encode()).decode()


def is_current(token: str) -> bool:
    """Whether the value was encrypted with the current key."""
    try:
        _keys().current.decrypt(token.encode())
    except InvalidToken:
        return False
    return True


def decrypt(token: str) -> str:
    keys = _keys()
    for key in (keys.current, *keys.previous):
        try:
            return key.decrypt(token.encode()).decode()
        except InvalidToken:
            continue
    # Neither the current key nor an earlier one: lost key or damaged value.
    raise ValueError("Unable to decrypt value")


def refresh(token: str) -> str:
    """The same secret under the current key; unchanged if it already is. Used wherever a
    stored value is copied, so a copy never needs an old key."""
    return token if is_current(token) else encrypt(decrypt(token))
