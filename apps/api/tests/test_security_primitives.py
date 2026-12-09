import base64
import os

import pyotp
import pytest
from cryptography.fernet import Fernet
from pydantic import ValidationError

from app.core import crypto, mfa
from app.core.config import Settings
from app.core.security import hash_password, password_policy_violations, verify_password


def test_password_hash_roundtrip() -> None:
    h = hash_password("Some-Password-1")
    assert h.startswith("$argon2id$")
    assert verify_password("Some-Password-1", h)
    assert not verify_password("other", h)
    assert not verify_password("anything", None)


def test_password_policy() -> None:
    assert password_policy_violations("Str0ng-Enough!") == []
    assert "validation.password.too_short" in password_policy_violations("Ab1!")
    assert "validation.password.too_simple" in password_policy_violations("alllowercaseletters")


def test_encryption_roundtrip() -> None:
    token = crypto.encrypt("JBSWY3DPEHPK3PXP")
    assert "JBSWY3DPEHPK3PXP" not in token
    assert crypto.decrypt(token) == "JBSWY3DPEHPK3PXP"


def test_totp_rejects_malformed_and_replayed_codes() -> None:
    secret = pyotp.random_base32()
    assert mfa.verify_totp(secret, "abc", None) is None
    code = pyotp.TOTP(secret).now()
    step = mfa.verify_totp(secret, code, None)
    assert step is not None
    assert mfa.verify_totp(secret, code, step) is None


def test_recovery_codes_format_and_normalisation() -> None:
    codes = [c for _ in range(50) for c in mfa.generate_recovery_codes()]
    assert len(set(codes)) == len(codes)
    for code in codes:
        assert len(code) == 11 and code[5] == "-"
        normalized = mfa.normalize_recovery_code(code)
        assert normalized.isalnum() and len(normalized) == 10
        # Users may type them lower-case, with spaces, or without the hyphen.
        assert mfa.normalize_recovery_code(f" {code.lower().replace('-', ' ')} ") == normalized


def _prod_settings(**overrides: object) -> Settings:
    base: dict[str, object] = {
        "environment": "production",
        "database_url": "postgresql+psycopg://u:p@db/x",
        "encryption_key": Fernet.generate_key().decode(),
        "cookie_secure": True,
        "allowed_origins": ["https://app.example.com"],
        # Sprint 03: mandatory in production (document encryption key, https links).
        "storage_encryption_key": base64.urlsafe_b64encode(os.urandom(32)).decode(),
        "app_base_url": "https://app.example.com",
    }
    return Settings(**{**base, **overrides})  # type: ignore[arg-type]


def test_production_settings_accept_secure_configuration() -> None:
    assert _prod_settings().environment == "production"


@pytest.mark.parametrize(
    "overrides",
    [
        {"encryption_key": "dev-insecure-change-me"},
        {"encryption_key": ""},
        {"encryption_key": "not-a-fernet-key"},
        {"cookie_secure": False},
        {"allowed_origins": ["http://app.example.com"]},
        {"allowed_origins": ["*"]},
        {"allowed_origins": ["https://*.example.com"]},
        {"allowed_origins": []},
        # Sprint 03
        {"storage_encryption_key": "dev-insecure-change-me"},
        {"storage_encryption_key": "too-short"},
        {"storage_encryption_key": base64.urlsafe_b64encode(os.urandom(16)).decode()},
        {"av_backend": "disabled"},
        {"app_base_url": "http://app.example.com"},
    ],
)
def test_production_settings_refuse_insecure_values(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        _prod_settings(**overrides)
