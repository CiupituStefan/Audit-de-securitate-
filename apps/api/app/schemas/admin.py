"""Platform administration schemas (Sprint 03)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import Field

from app.core.rbac import OrganizationKind, Role
from app.schemas.audits import OrgRef, UserRef
from app.schemas.common import ApiModel


class AdminOrganizationOut(ApiModel):
    id: uuid.UUID
    name: str
    slug: str
    kind: OrganizationKind
    country_code: str | None
    is_active: bool
    created_at: datetime
    member_count: int
    active_link_count: int
    without_admin: bool = False  # Sprint 19: active, but nobody can administer it


class UserDeactivate(ApiModel):
    reason: str | None = Field(default=None, min_length=10, max_length=2000)


class UserImpactOut(ApiModel):
    """Sprint 19: the organisations a deactivation would leave without administrator."""

    last_admin_of: list[OrgRef]


class OrganizationImpactOut(ApiModel):
    """Sprint 18: what is still going on for an organisation."""

    open_audits: int
    valid_authorizations: int
    active_agents: int
    live_tasks: int
    active_links: int


class LinkCreate(ApiModel):
    provider_organization_id: uuid.UUID
    client_organization_id: uuid.UUID


class LinkRevoke(ApiModel):
    reason: str = Field(min_length=3, max_length=2000)


class MfaResetRequest(ApiModel):
    """Why the reset is needed and how the person's identity was verified out of band
    (kept in the audit log)."""

    reason: str = Field(min_length=10, max_length=2000)


class LinkOut(ApiModel):
    id: uuid.UUID
    provider: OrgRef
    client: OrgRef
    created_at: datetime
    created_by: UserRef | None
    revoked_at: datetime | None
    revoked_by: UserRef | None
    revocation_reason: str | None


class AdminMembershipOut(ApiModel):
    organization: OrgRef
    role: Role
    is_active: bool


class AdminUserOut(ApiModel):
    id: uuid.UUID
    email: str
    full_name: str
    is_active: bool
    is_platform_admin: bool
    mfa_enabled: bool
    created_at: datetime
    memberships: list[AdminMembershipOut]


class StoredFilesKeyOut(ApiModel):
    """How many files were found with a key, by its name."""

    name: str
    files: int
    current: bool


class StoredFilesProblemOut(ApiModel):
    source: str
    result: str
    count: int
    since: datetime


class StoredFilesOut(ApiModel):
    """Sprint 23: numbers only, no file and no client."""

    total: int
    never_checked: int
    late: int
    days: int
    oldest_check_at: datetime | None
    last_check_at: datetime | None
    keys: list[StoredFilesKeyOut]
    problems: list[StoredFilesProblemOut]
