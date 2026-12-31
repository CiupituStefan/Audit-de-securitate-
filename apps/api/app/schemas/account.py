"""Sprint 21: a person's own account, and the right of platform administrator."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import EmailStr, Field

from app.core.accounts import REASON_MAX, REASON_MIN, GrantOutcome, GrantState, GrantVia
from app.schemas.audits import UserRef
from app.schemas.auth import LocaleCode
from app.schemas.common import ApiModel
from app.schemas.people import IdentityIn


class EmailChangeIn(IdentityIn):
    email: EmailStr = Field(max_length=320)


class EmailChangeOut(ApiModel):
    new_email: str
    requested_at: datetime
    expires_at: datetime


class LinkIn(ApiModel):
    token: str = Field(min_length=20, max_length=200)


class EmailChangedOut(ApiModel):
    email: str


class RecoveryCodesOut(ApiModel):
    recovery_codes: list[str]  # shown once


class OfferOut(ApiModel):
    """This person was proposed and approved as platform administrator."""

    offered_at: datetime
    expires_at: datetime


class AccountSecurityOut(ApiModel):
    has_password: bool
    recovery_codes_left: int
    recovery_codes_made_at: datetime | None
    recovery_codes_few: bool
    # This session began with a recovery code a short while ago: what somebody does who lost
    # the device needs no code (Sprint 22).
    recovery_sign_in: bool
    email_change: EmailChangeOut | None
    platform_admin_offer: OfferOut | None


class OwnEventOut(ApiModel):
    id: int
    occurred_at: datetime
    action: str
    what: str
    outcome: str
    by_administrator: bool
    ip_address: str | None
    browser: str | None


# --- platform administrators ---------------------------------------------------------------


class PlatformAdminIn(IdentityIn):
    email: EmailStr = Field(max_length=320)
    full_name: str = Field(min_length=2, max_length=200)
    locale: LocaleCode = "ro"
    reason: str = Field(min_length=REASON_MIN, max_length=REASON_MAX)


class PlatformAdminRefuseIn(ApiModel):
    reason: str | None = Field(default=None, min_length=REASON_MIN, max_length=REASON_MAX)


class PlatformAdminEndIn(IdentityIn):
    reason: str = Field(min_length=REASON_MIN, max_length=REASON_MAX)


class PlatformAdminOut(ApiModel):
    user: UserRef
    email: str
    is_active: bool
    is_me: bool
    since: datetime
    via: GrantVia
    proposed_by: UserRef | None
    approved_by: UserRef | None


class PlatformAdminProposalOut(ApiModel):
    id: uuid.UUID
    state: GrantState
    full_name: str
    email: str
    new_account: bool
    reason: str | None
    proposed_by: UserRef | None
    proposed_at: datetime
    approved_by: UserRef | None
    expires_at: datetime | None
    # Somebody else's, still to be decided.
    can_approve: bool
    mine: bool


class PlatformAdminPastOut(ApiModel):
    id: uuid.UUID
    full_name: str | None  # empty when there never was an account
    outcome: GrantOutcome
    since: datetime | None  # when they had the right
    closed_at: datetime
    closed_by: UserRef | None
    reason: str | None


class PlatformAdminsOut(ApiModel):
    administrators: list[PlatformAdminOut]
    proposals: list[PlatformAdminProposalOut]
    past: list[PlatformAdminPastOut]
    can_propose: bool  # another active administrator could approve
    offer_days: int
