"""Schemas for the client document library (Sprint 10)."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import Field

from app.core.library import Classification, DocStatus, DocType, ReviewStatus, ShareStatus
from app.schemas.audits import UserRef
from app.schemas.common import ApiModel

Note = Field(default=None, max_length=4000)


class DocumentCreate(ApiModel):
    title: str = Field(min_length=1, max_length=400)
    description: str | None = Note
    doc_type: DocType
    classification: Classification
    owner_user_id: uuid.UUID | None = None
    tags: list[str] = Field(default_factory=list, max_length=50)
    review_date: date | None = None
    expiry_date: date | None = None


class DocumentUpdate(ApiModel):
    version: int = Field(ge=1)
    title: str | None = Field(default=None, min_length=1, max_length=400)
    description: str | None = Note
    doc_type: DocType | None = None
    classification: Classification | None = None
    owner_user_id: uuid.UUID | None = None
    tags: list[str] | None = Field(default=None, max_length=50)
    review_date: date | None = None
    expiry_date: date | None = None


class DocumentTransition(ApiModel):
    version: int = Field(ge=1)
    status: DocStatus
    note: str | None = Note


class VersionOut(ApiModel):
    id: uuid.UUID
    number: int
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    note: str | None
    uploaded_by: UserRef | None
    uploaded_at: datetime
    scan_status: str
    # Sprint 12: when the content was disposed of (the metadata stays).
    disposed_at: datetime | None = None


class ShareSummary(ApiModel):
    id: uuid.UUID
    audit_id: uuid.UUID
    audit_reference: str
    version_number: int
    status: ShareStatus
    origin: str
    note: str | None
    requested_by: UserRef | None
    requested_at: datetime
    decided_by: UserRef | None
    decided_at: datetime | None
    decision_note: str | None
    shared_at: datetime | None
    revoked_at: datetime | None
    revoke_note: str | None
    version: int
    # UI hints; every action is re-checked server-side.
    can_decide: bool = False
    can_revoke: bool = False


class DocumentOut(ApiModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    reference: str
    title: str
    description: str | None
    doc_type: DocType
    classification: Classification
    owner: UserRef | None
    tags: list[str]
    review_date: date | None
    expiry_date: date | None
    review_due: bool
    expiring: bool
    status: DocStatus
    version: int
    current_version: VersionOut | None
    latest_version_number: int | None
    open_shares: int
    created_by: UserRef | None
    created_at: datetime
    updated_at: datetime


class DocumentDetail(DocumentOut):
    versions: list[VersionOut]
    shares: list[ShareSummary]
    can_share: bool
    can_edit: bool


class ShareIn(ApiModel):
    audit_id: uuid.UUID
    version_id: uuid.UUID
    note: str | None = Note


class ShareDecisionIn(ApiModel):
    decision: Literal["approve", "reject"]
    note: str | None = Note


class ShareRevokeIn(ApiModel):
    version: int | None = Field(default=None, ge=1)
    note: str = Field(min_length=1, max_length=4000)


class AuditOption(ApiModel):
    id: uuid.UUID
    reference: str
    title: str
    status: str


class PendingApprovalOut(ApiModel):
    share: ShareSummary
    document_id: uuid.UUID
    reference: str
    title: str


# --- in an audit ---------------------------------------------------------------------


class ReviewIn(ApiModel):
    status: ReviewStatus
    note: str | None = Note
    internal_note: str | None = Note


class ReviewOut(ApiModel):
    id: uuid.UUID
    status: ReviewStatus
    note: str | None
    # Provider side only (``None`` for the client).
    internal_note: str | None
    reviewed_by: UserRef | None
    reviewed_at: datetime


class LinkIn(ApiModel):
    kind: Literal["compliance", "finding", "vulnerability", "risk"]
    target_id: uuid.UUID | None = None
    framework: str | None = Field(default=None, max_length=32)
    control_id: str | None = Field(default=None, max_length=40)
    note: str | None = Note


class LinkOut(ApiModel):
    id: uuid.UUID
    kind: str
    target_id: uuid.UUID | None
    framework: str | None
    control_id: str | None
    label: str
    note: str | None
    added_by: UserRef | None
    added_at: datetime


class SharedDocumentOut(ApiModel):
    id: uuid.UUID  # the share
    document_id: uuid.UUID
    reference: str
    title: str
    description: str | None
    doc_type: DocType
    classification: Classification
    expiry_date: date | None
    expired: bool
    version: VersionOut
    status: ShareStatus
    origin: str
    shared_at: datetime | None
    requested_at: datetime
    revoked_at: datetime | None
    revoke_note: str | None
    decision_note: str | None
    reviews: list[ReviewOut]
    latest_review: ReviewOut | None
    links: list[LinkOut]
    risk_sources: list[LinkOut]
    can_download: bool


class TargetLinkOut(ApiModel):
    link: LinkOut
    share_id: uuid.UUID
    reference: str
    title: str
    version_number: int
    review_status: ReviewStatus | None


class ReusableOut(ApiModel):
    version_id: uuid.UUID
    document_id: uuid.UUID
    reference: str
    title: str
    classification: Classification
    version_number: int
    filename: str
    shared: bool
    usable: bool


class FromLibraryIn(ApiModel):
    library_version_id: uuid.UUID
    version: int | None = Field(default=None, ge=1)
