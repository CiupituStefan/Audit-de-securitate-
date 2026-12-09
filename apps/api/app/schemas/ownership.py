"""Schemas for proof of asset control (Sprint 03)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import Field, field_validator

from app.core.audit_domain import AttestationStatus, DomainCheckOutcome
from app.schemas.audits import UserRef
from app.schemas.common import ApiModel
from app.schemas.validators import normalize_hostname, normalize_network


class DomainChallengeCreate(ApiModel):
    domain: str = Field(min_length=3, max_length=253)

    @field_validator("domain")
    @classmethod
    def _domain(cls, v: str) -> str:
        host = normalize_hostname(v)
        if "." not in host:
            raise ValueError("validation.invalid_domain")
        return host


class DomainCheckOut(ApiModel):
    id: uuid.UUID
    checked_at: datetime
    checked_by: UserRef | None
    outcome: DomainCheckOutcome
    query_name: str
    resolver: str | None
    evidence: dict[str, Any]


class DomainVerificationOut(ApiModel):
    id: uuid.UUID
    domain: str
    status: str  # pending | verified | expired | revoked (effective)
    record_name: str
    record_value: str
    expires_at: datetime
    verified_at: datetime | None
    valid_until: datetime | None
    last_checked_at: datetime | None
    created_by: UserRef | None
    created_at: datetime
    checks: list[DomainCheckOut]


class AttestationCreate(ApiModel):
    cidr: str = Field(min_length=3, max_length=64)
    document_id: uuid.UUID
    authorized_person_name: str = Field(min_length=2, max_length=200)
    authorized_person_title: str | None = Field(default=None, max_length=200)
    statement: str = Field(min_length=20, max_length=5000)

    _cidr = field_validator("cidr")(lambda cls, v: normalize_network(v))


class AttestationDecision(ApiModel):
    note: str | None = Field(default=None, max_length=2000)


class AttestationOut(ApiModel):
    id: uuid.UUID
    cidr: str
    status: str  # pending | confirmed | rejected | revoked | expired (effective)
    raw_status: AttestationStatus
    document_id: uuid.UUID
    document_filename: str | None
    authorized_person_name: str
    authorized_person_title: str | None
    statement: str
    submitted_by: UserRef | None
    decided_by: UserRef | None
    decided_at: datetime | None
    decision_note: str | None
    valid_until: datetime | None
    created_at: datetime


class DocumentChoice(ApiModel):
    id: uuid.UUID
    filename: str
    audit_reference: str
    authorization_version: int
    uploaded_at: datetime
