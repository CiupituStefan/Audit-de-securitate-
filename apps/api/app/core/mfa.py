"""TOTP-based multi-factor authentication (RFC 6238)."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime

import pyotp

from app.core.config import get_settings

# Unambiguous alphabet (no 0/O, 1/I/L) for human-typed recovery codes.
_RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"


def generate_secret() -> str:
    return str(pyotp.random_base32())


def provisioning_uri(secret: str, account_name: str) -> str:
    return str(
        pyotp.TOTP(secret).provisioning_uri(
            name=account_name, issuer_name=get_settings().mfa_issuer
        )
    )


def verify_totp(secret: str, code: str, last_used_step: int | None) -> int | None:
    """Verify a TOTP code allowing +/-1 step of clock drift.

    Returns the matched time-step so callers can persist it and reject replays,
    or ``None`` when the code is invalid or was already used.
    """
    code = code.strip().replace(" ", "")
    if not code.isdigit() or len(code) != 6:
        return None
    totp = pyotp.TOTP(secret)
    now_step = totp.timecode(datetime.now(UTC))
    for step in (now_step - 1, now_step, now_step + 1):
        if last_used_step is not None and step <= last_used_step:
            continue
        if pyotp.utils.strings_equal(totp.generate_otp(step), code):
            return int(step)
    return None


def normalize_recovery_code(code: str) -> str:
    """Canonical form used for hashing: upper-case, no separators or spaces."""
    return code.strip().upper().replace("-", "").replace(" ", "")


def generate_recovery_codes(count: int = 10) -> list[str]:
    """Return display-formatted codes (``XXXXX-XXXXX``, ~49 bits of entropy each).

    Store only ``hash_token(normalize_recovery_code(code))``.
    """
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(10))
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes
