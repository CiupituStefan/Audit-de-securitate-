from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import EmailStr, Field, field_validator

from app.core.rbac import OrganizationKind, Role
from app.core.security import password_policy_violations
from app.core.sso import AuthMethod
from app.schemas.common import ApiModel
from app.schemas.user_keys import KeyAnswerIn

LocaleCode = Literal["ro", "en"]
AuthStatus = Literal["authenticated", "mfa_required", "mfa_enrollment_required"]


def validate_password_strength(value: str) -> str:
    problems = password_policy_violations(value)
    if problems:
        raise ValueError(problems[0])
    return value


class LoginRequest(ApiModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class MfaCodeRequest(ApiModel):
    code: str = Field(min_length=6, max_length=12)


class MfaReplaceRequest(ApiModel):
    """Sprint 22: the password, if the account has one, and a code of the authenticator in
    use; without a code only shortly after a sign-in with a recovery code."""

    current_password: str | None = Field(default=None, max_length=256)
    code: str | None = Field(default=None, min_length=6, max_length=12)
    key: KeyAnswerIn | None = None


class PasswordChangeRequest(ApiModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)

    _strength = field_validator("new_password")(validate_password_strength)


class PasswordForgotRequest(ApiModel):
    email: EmailStr


class TokenPasswordRequest(ApiModel):
    """Password reset or invitation acceptance with a single-use token."""

    token: str = Field(min_length=20, max_length=200)
    new_password: str = Field(min_length=1, max_length=256)

    _strength = field_validator("new_password")(validate_password_strength)


class MembershipOut(ApiModel):
    organization_id: uuid.UUID
    organization_name: str
    organization_kind: OrganizationKind
    role: Role


class UserOut(ApiModel):
    id: uuid.UUID
    email: str
    full_name: str
    locale: LocaleCode
    is_platform_admin: bool
    mfa_enabled: bool
    created_at: datetime
    memberships: list[MembershipOut]
    # False for people who joined through single sign-on and never chose a password.
    has_password: bool


class SsoOrganization(ApiModel):
    organization_id: uuid.UUID
    organization_name: str


class SessionOut(ApiModel):
    status: AuthStatus
    user: UserOut
    csrf_token: str | None = None
    expires_at: datetime
    # Sprint 13. ``sso_organization``: the only one an SSO session opens.
    # ``sso_required``: organisations this password session leaves closed.
    auth_method: AuthMethod
    sso_organization: SsoOrganization | None = None
    sso_required: list[SsoOrganization] = []
    # Sprint 22. ``has_keys``: a key can take the place of the code. ``codes_off``: it has
    # to. ``key_required``: only the person's own account is open, because administrators
    # need a key here and this session began without one.
    has_keys: bool = False
    codes_off: bool = False
    key_required: bool = False


class MfaEnrollmentStart(ApiModel):
    secret: str
    otpauth_uri: str


class MfaEnrollmentConfirmed(ApiModel):
    recovery_codes: list[str]


class UserUpdateRequest(ApiModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=200)
    locale: LocaleCode | None = None
