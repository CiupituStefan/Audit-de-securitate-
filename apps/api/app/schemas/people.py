"""People who leave, and what is held about a person (Sprint 19)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import Field, model_validator

from app.core.personal_data import (
    REASON_MAX,
    REASON_MIN,
    Blocker,
    RemovalEventKind,
    RemovalStatus,
)
from app.schemas.audits import OrgRef, UserRef
from app.schemas.common import ApiModel
from app.schemas.user_keys import KeyAnswerIn
from app.services.people.places import Outcome
from app.services.people.search import MIN_LENGTH


class IdentityIn(ApiModel):
    """The person proves again who they are (``services/stepup.py``)."""

    password: str | None = Field(default=None, max_length=256)
    # One of the two (Sprint 22).
    code: str | None = Field(default=None, min_length=6, max_length=12)
    key: KeyAnswerIn | None = None

    @model_validator(mode="after")
    def _one_proof(self) -> IdentityIn:
        given = (self.code is not None) + (self.key is not None)
        if given != 1 and not (given == 0 and isinstance(self, RecoveringIn)):
            raise ValueError("validation.one_proof")
        return self


class RecoveringIn(IdentityIn):
    """For what somebody does who lost the device: neither, shortly after a sign-in with a
    recovery code."""


# --- leaving an organisation ---------------------------------------------------------------


class WorkItemOut(ApiModel):
    id: uuid.UUID
    label: str
    title: str
    audit: str | None


class WorkKindOut(ApiModel):
    kind: str
    count: int
    items: list[WorkItemOut]  # the first ones


class OpenWorkOut(ApiModel):
    total: int
    kinds: list[WorkKindOut]
    last_admin: bool


class LeaveIn(ApiModel):
    # by kind of work; a kind that is not named is left without an owner
    successors: dict[str, uuid.UUID | None] = Field(default_factory=dict, max_length=20)
    reason: str | None = Field(default=None, min_length=REASON_MIN, max_length=REASON_MAX)


class HandedOverOut(ApiModel):
    kind: str
    count: int
    given: int
    successor: UserRef | None


class DepartureOut(ApiModel):
    items: list[HandedOverOut]


# --- where a person appears ----------------------------------------------------------------


class PlaceOut(ApiModel):
    category: str
    outcome: Outcome
    count: int | None
    area: str | None


class PersonPlacesOut(ApiModel):
    user: UserRef
    places: list[PlaceOut]


class PeopleSearchIn(ApiModel):
    q: str = Field(min_length=MIN_LENGTH, max_length=100)


class FoundOut(ApiModel):
    source: str
    id: uuid.UUID
    organization: str
    audit: str | None
    names: list[str]
    changeable: bool
    link: str


class PeopleSearchOut(ApiModel):
    items: list[FoundOut]
    more: list[str]  # kinds of record with more results than shown


# --- removal -------------------------------------------------------------------------------


class RemovalIn(IdentityIn):
    reason: str = Field(min_length=REASON_MIN, max_length=REASON_MAX)


class RemovalRefuseIn(ApiModel):
    note: str = Field(min_length=REASON_MIN, max_length=REASON_MAX)


class StandingOut(ApiModel):
    blocker: Blocker
    organization: OrgRef | None
    count: int


class RemovalOut(ApiModel):
    """What the person and an administrator of theirs see: never where else they belong."""

    id: uuid.UUID
    status: RemovalStatus
    requested_at: datetime
    execute_after: datetime | None
    ended_at: datetime | None
    can_cancel: bool


class RemovalEventOut(ApiModel):
    kind: RemovalEventKind
    occurred_at: datetime
    actor: UserRef | None


class AdminRemovalOut(RemovalOut):
    user: UserRef
    code: str
    reason: str
    requested_by: UserRef | None
    organization: OrgRef | None
    prepared_by: UserRef | None
    approved_by: UserRef | None
    decision_note: str | None
    standing: list[StandingOut]
    result: dict[str, int] | None
    events: list[RemovalEventOut]


class RemovalsOut(ApiModel):
    items: list[AdminRemovalOut]
    # Two different administrators are needed, neither of them the person.
    administrators: int
    wait_days: int


class OrgRemovalOut(ApiModel):
    removal: RemovalOut | None
    standing: list[StandingOut]


class MyDataOut(ApiModel):
    places: list[PlaceOut]
    removal: RemovalOut | None
    standing: list[StandingOut]
    wait_days: int
