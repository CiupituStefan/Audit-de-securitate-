"""Schemas for single sign-on (Sprint 13). No schema returns the client secret."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from pydantic import EmailStr, Field, field_validator

from app.core.accounts import MfaMethod
from app.core.sso import DOMAINS_MAX, NAME_MAX, AuthMethod, ConnectionStatus, LinkMethod, SsoError
from app.schemas.audits import UserRef
from app.schemas.auth import LocaleCode
from app.schemas.common import ApiModel
from app.schemas.operations import HistoryOut
from app.schemas.ownership import DomainVerificationOut
from app.schemas.validators import normalize_hostname


class ConnectionIn(ApiModel):
    display_name: str = Field(min_length=2, max_length=NAME_MAX)
    issuer: str = Field(min_length=8, max_length=500)
    client_id: str = Field(min_length=1, max_length=300)
    # Write-only. Omitted: the one already stored for the same issuer and client.
    client_secret: str | None = Field(default=None, min_length=8, max_length=1000, repr=False)
    secret_expires_on: date | None = None
    domains: list[str] = Field(min_length=1, max_length=DOMAINS_MAX)
    sso_required: bool = False

    @field_validator("domains")
    @classmethod
    def _domains(cls, values: list[str]) -> list[str]:
        out = [normalize_hostname(v) for v in values]
        if any("." not in d for d in out):
            raise ValueError("validation.invalid_domain")
        return out

    def values(self) -> dict[str, Any]:
        return self.model_dump(exclude={"version"})


class ConnectionUpdate(ConnectionIn):
    version: int = Field(ge=1)


class VersionIn(ApiModel):
    version: int = Field(ge=1)


class DomainState(ApiModel):
    domain: str
    proven_until: datetime | None


class ConnectionOut(ApiModel):
    id: uuid.UUID
    number: int
    status: ConnectionStatus
    display_name: str
    issuer: str
    client_id: str
    secret_expires_on: date | None
    domains: list[DomainState]
    sso_required: bool
    author: UserRef | None
    created_at: datetime
    tested_at: datetime | None
    tested_by: UserRef | None
    last_test_error: SsoError | None
    approved_by: UserRef | None
    approved_at: datetime | None
    closed_by: UserRef | None
    closed_at: datetime | None
    version: int
    can_approve: bool


class LinkedMember(ApiModel):
    user: UserRef
    is_admin: bool
    identity_id: uuid.UUID | None
    company_email: str | None
    method: LinkMethod | None
    linked_at: datetime | None
    last_login_at: datetime | None


class SsoOverview(ApiModel):
    redirect_uri: str
    required: bool
    administrators: int
    active: ConnectionOut | None
    draft: ConnectionOut | None
    previous: list[ConnectionOut]
    domains: list[DomainVerificationOut]
    members: list[LinkedMember]
    history: list[HistoryOut]


class StartIn(ApiModel):
    email: EmailStr
    locale: LocaleCode


class StartOut(ApiModel):
    authorization_url: str


class PendingLinkOut(ApiModel):
    organization_name: str
    connection_name: str
    company_email: str


class MySessionOut(ApiModel):
    id: uuid.UUID
    current: bool
    auth_method: AuthMethod
    mfa_method: MfaMethod | None  # empty for sessions older than Sprint 22
    # Only when the caller's session opens that organisation.
    organization_name: str | None
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    ip_address: str | None
    user_agent: str | None


class MyIdentityOut(ApiModel):
    id: uuid.UUID
    organization_name: str
    company_email: str
    linked_at: datetime
    last_login_at: datetime | None


class RevokedOut(ApiModel):
    revoked: int
