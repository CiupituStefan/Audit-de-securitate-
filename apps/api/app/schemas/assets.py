"""Schemas for the asset inventory (Sprint 02)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import EmailStr, Field, field_validator, model_validator

from app.core.audit_domain import (
    AssetEnvironment,
    AssetSource,
    AssetType,
    Criticality,
    VerificationStatus,
)
from app.schemas.common import ApiModel
from app.schemas.validators import normalize_hostname, normalize_ip


class AssetFields(ApiModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    asset_type: AssetType | None = None
    description: str | None = Field(default=None, max_length=5000)
    ip_address: str | None = Field(default=None, max_length=45)
    hostname: str | None = Field(default=None, max_length=253)
    operating_system: str | None = Field(default=None, max_length=120)
    environment: AssetEnvironment | None = None
    criticality: Criticality | None = None
    owner_name: str | None = Field(default=None, max_length=200)
    owner_email: EmailStr | None = None
    audit_id: uuid.UUID | None = None

    @field_validator("ip_address", mode="after")
    @classmethod
    def _ip(cls, v: str | None) -> str | None:
        return normalize_ip(v) if v else None

    @field_validator("hostname", mode="after")
    @classmethod
    def _host(cls, v: str | None) -> str | None:
        return normalize_hostname(v) if v else None

    @field_validator("description", "operating_system", "owner_name", mode="after")
    @classmethod
    def _blank_to_none(cls, v: str | None) -> str | None:
        return v or None


class AssetCreate(AssetFields):
    name: str = Field(min_length=2, max_length=200)
    asset_type: AssetType
    environment: AssetEnvironment
    criticality: Criticality


class AssetUpdate(AssetFields):
    @model_validator(mode="after")
    def _required_not_null(self) -> AssetUpdate:
        for name in ("name", "asset_type", "environment", "criticality"):
            if name in self.model_fields_set and getattr(self, name) is None:
                raise ValueError("validation.field_required")
        return self


class AssetVerify(ApiModel):
    method: str = Field(min_length=3, max_length=2000)


class AssetOut(ApiModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    audit_id: uuid.UUID | None
    name: str
    asset_type: AssetType
    description: str | None
    ip_address: str | None
    hostname: str | None
    operating_system: str | None
    environment: AssetEnvironment
    criticality: Criticality
    owner_name: str | None
    owner_email: str | None
    source: AssetSource
    verification_status: VerificationStatus
    last_verified_at: datetime | None
    verification_method: str | None
    created_at: datetime
    updated_at: datetime


class InventoryPermissions(ApiModel):
    manage: bool
    verify: bool
