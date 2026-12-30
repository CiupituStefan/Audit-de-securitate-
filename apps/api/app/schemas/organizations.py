from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any

from pydantic import EmailStr, Field, field_validator

from app.core.rbac import OrganizationKind, Role
from app.schemas.auth import LocaleCode, validate_password_strength
from app.schemas.common import ApiModel

_SLUG = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?$")


class OrganizationCreate(ApiModel):
    name: str = Field(min_length=2, max_length=200)
    slug: str = Field(min_length=2, max_length=80)
    kind: OrganizationKind
    country_code: str | None = Field(default=None, min_length=2, max_length=2)

    @field_validator("slug")
    @classmethod
    def _slug(cls, v: str) -> str:
        if not _SLUG.match(v):
            raise ValueError("validation.invalid_value")
        return v

    @field_validator("country_code")
    @classmethod
    def _country(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if not v.isalpha():
            raise ValueError("validation.invalid_value")
        return v.upper()


class OrganizationOut(ApiModel):
    id: uuid.UUID
    name: str
    slug: str
    kind: OrganizationKind
    country_code: str | None
    is_active: bool
    created_at: datetime


class MemberCreate(ApiModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=200)
    role: Role
    locale: LocaleCode = "ro"
    initial_password: str = Field(min_length=1, max_length=256)

    _strength = field_validator("initial_password")(validate_password_strength)


class MemberOut(ApiModel):
    user_id: uuid.UUID
    email: str
    full_name: str
    role: Role
    mfa_enabled: bool
    is_active: bool
    joined_at: datetime
    membership_active: bool = True
    invitation_pending: bool = False


class AuditEventOut(ApiModel):
    id: int
    occurred_at: datetime
    action: str
    outcome: str
    actor_email: str | None
    target_type: str | None
    target_id: str | None
    ip_address: str | None
    details: dict[str, Any]


class DashboardSummary(ApiModel):
    organization: OrganizationOut
    role: Role | None
    member_count: int
    members_without_mfa: int
    security_events_24h: int
    failed_logins_24h: int


# ---------------------------------------------------------------------------
# Sprint 03: member management and invitations
# ---------------------------------------------------------------------------


class MemberUpdate(ApiModel):
    role: Role | None = None
    is_active: bool | None = None
    # Sprint 19: only a platform administrator, to leave an organisation without an
    # administrator in an emergency.
    reason: str | None = Field(default=None, min_length=10, max_length=2000)


class InvitationCreate(ApiModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=200)
    role: Role
    locale: LocaleCode = "ro"


class OrganizationUpdate(ApiModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    is_active: bool | None = None
