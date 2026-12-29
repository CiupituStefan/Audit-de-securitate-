"""Own lists of controls, assessments with sources and the client's page (Sprint 17)."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import Field

from app.core.compliance import (
    FRAMEWORK_KEY,
    AssessmentSourceKind,
    ListOwner,
    ObservationMethod,
    SourceProblem,
    Unassessed,
)
from app.core.library import ShareStatus
from app.core.reports import ComplianceStatus
from app.schemas.audits import OrgRef
from app.schemas.client_fixes import TeamFixOut
from app.schemas.client_risks import AuditRef
from app.schemas.common import ApiModel
from app.schemas.questionnaires import LinkedAnswerOut
from app.schemas.reports import AssessmentOut

Title = dict[str, str] | None  # by language; null: the source text is not reproduced

# --- own lists --------------------------------------------------------------------------------


class ListImportIn(ApiModel):
    """What the person importing a file says about it."""

    framework: str = Field(pattern=FRAMEWORK_KEY)
    name: str = Field(min_length=2, max_length=200)
    version: str = Field(min_length=1, max_length=40)
    language: str = Field(pattern=r"^[a-z]{2}(-[A-Z]{2})?$")
    content_class: Literal["LICENSED", "CLIENT_PROVIDED"]
    publisher: str = Field(min_length=2, max_length=200)
    source: str = Field(min_length=3, max_length=500)
    licence: str = Field(min_length=2, max_length=200)
    usage_rights: str = Field(min_length=2, max_length=4000)
    licence_attestation: str | None = Field(default=None, max_length=2000)
    complete: bool
    completeness_note: str | None = Field(default=None, max_length=2000)


class FileErrorOut(ApiModel):
    row: int  # 1 is the first control; 0: the file as a whole
    code: str
    detail: str


class PreviewControl(ApiModel):
    control_id: str
    parent: str | None
    kind: str
    title: Title
    body: str | None


class ChangesOut(ApiModel):
    """Against the newest list of the same framework the organisation already has."""

    version: str
    revision: int
    added: int
    removed: int
    changed: int


class ListImportOut(ApiModel):
    imported: bool
    created: bool  # false: the same content was already the latest
    catalog_id: uuid.UUID | None
    sha256: str
    controls: int
    headings: int
    errors: list[FileErrorOut]
    sample: list[PreviewControl]
    changes: ChangesOut | None


class OfferIn(ApiModel):
    audit_id: uuid.UUID


class OfferOut(ApiModel):
    id: uuid.UUID
    audit: AuditRef
    offered_at: datetime
    in_use: bool  # the audit has assessed with it; it cannot be taken back


class OwnListOut(ApiModel):
    id: uuid.UUID
    framework: str
    name: str
    version: str
    revision: int
    language: str
    content_class: str
    publisher: str
    source: str
    licence: str
    usage_rights: str
    status: str  # the latest review
    completeness: str
    completeness_note: str | None
    controls: int
    imported_at: datetime
    newest: bool
    audits: int  # how many audits work with it
    offers: list[OfferOut]


class OwnListsOut(ApiModel):
    organization: OrgRef
    kind: str
    manage: bool
    offer: bool
    lists: list[OwnListOut]
    running_audits: list[AuditRef]


# --- frameworks of a scope --------------------------------------------------------------------


class ScopeFrameworkOut(ApiModel):
    key: str
    name: str
    owner: ListOwner | None
    has_list: bool


# --- the team's pages -------------------------------------------------------------------------


class ControlListOut(ApiModel):
    id: str
    owner: ListOwner
    name: str
    version: str
    source: str
    licence: str | None
    reviewed: str
    completeness: str
    completeness_note: Title
    needs_interpretation: bool


class FrameworkOut(ApiModel):
    key: str
    name: str
    in_scope: bool
    fixed: bool
    lists: list[ControlListOut]
    current: ControlListOut | None
    total: int
    assessed: int
    counts: dict[str, int]
    no_source: int
    source_problems: int
    unassessed: Unassessed | None


class ControlRow(ApiModel):
    id: str
    title: Title
    heading: bool
    parent: str | None
    recommended: bool
    status: ComplianceStatus
    assessment_id: uuid.UUID | None
    assessed_at: datetime | None
    sources: int
    no_source: bool
    source_problem: bool
    documents: int
    answers: int
    shared: bool


class FrameworkDetail(FrameworkOut):
    controls: list[ControlRow]


class SourceOut(ApiModel):
    kind: AssessmentSourceKind
    id: uuid.UUID | None
    label: str
    sha256: str | None
    problem: SourceProblem | None
    method: ObservationMethod | None
    on: date | None
    who: str | None
    text: str | None


class AssessmentView(AssessmentOut):
    sources: list[SourceOut]
    no_source: bool


class LinkedDocumentOut(ApiModel):
    share_id: uuid.UUID
    label: str
    status: ShareStatus
    note: str | None


class RelatedOut(ApiModel):
    framework: str
    version: str
    control_id: str
    relation: str
    rationale: str


class ControlDetail(ApiModel):
    framework: FrameworkOut
    id: str
    title: Title
    body: str | None
    status: ComplianceStatus
    can_assess: bool
    can_verify: bool
    history: list[AssessmentView]  # the first is the current one
    documents: list[LinkedDocumentOut]
    answers: list[LinkedAnswerOut]
    related: list[RelatedOut]
    shared: TeamFixOut | None


class SourceChoice(ApiModel):
    id: uuid.UUID
    label: str
    on: date | None
    text: Title


class SourceChoices(ApiModel):
    evidence: list[SourceChoice]
    documents: list[SourceChoice]
    answers: list[SourceChoice]


class NotApplicableIn(ApiModel):
    framework: str = Field(pattern=FRAMEWORK_KEY)
    control_ids: list[str] = Field(min_length=1, max_length=200)
    justification: str = Field(min_length=10, max_length=4000)
    list_id: str | None = Field(default=None, max_length=40)


class ControlRef(ApiModel):
    id: str
    title: Title


class GapRef(ControlRef):
    status: ComplianceStatus
    published: bool


class BeforeFramework(ApiModel):
    key: str
    name: str
    unassessed: Unassessed | None
    total: int
    not_assessed: list[ControlRef]
    no_source: list[ControlRef]
    source_problem: list[ControlRef]
    gaps: list[GapRef]


# --- the client's page ------------------------------------------------------------------------


class ColumnOut(ApiModel):
    audit: AuditRef
    published_at: datetime
    report_id: uuid.UUID
    version_id: uuid.UUID


class CellOut(ApiModel):
    status: ComplianceStatus
    assessed_at: datetime | None
    recommendation: str | None


class PublishedControl(ApiModel):
    id: str
    title: Title
    cells: list[CellOut | None]  # one for each column; null: not in that audit


class PublishedFrameworkOut(ApiModel):
    key: str
    name: str
    version: str
    owner: str | None
    other_versions: bool
    columns: list[ColumnOut]
    controls: list[PublishedControl]


class ComplianceOverview(ApiModel):
    organization: OrgRef
    frameworks: list[PublishedFrameworkOut]
