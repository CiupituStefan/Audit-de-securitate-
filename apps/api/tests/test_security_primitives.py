import pyotp

from app.core import crypto, mfa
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
