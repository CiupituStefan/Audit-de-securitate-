"""Versioned compliance catalogues: import, visibility, review, mappings (Sprint 06.1, R25).

Everything here is append-only (database triggers, ``app/db/roles.py``): an import adds a
catalogue revision and its controls; a correction is a new revision that supersedes the
previous one; a review is an event. Nothing is edited or deleted.

* The global part comes from the committed bundle ``official_catalogs.json`` (built and
  re-checked by ``infra/compliance/build_official_bundle.py``) and is loaded by
  ``seed_official`` (CLI ``compliance-seed``), never through the API.
* An administrator of an audit firm or of a client imports the organisation's own LICENSED
  or CLIENT_PROVIDED catalogues; they are visible to that organisation only, and to an
  audit that uses them (``lists.py``, Sprint 17). A licensed import requires an
  attestation that the organisation holds the licence.
* Mappings between controls are INTERNAL_MAPPING (or CLIENT_PROVIDED) and always need
  specialist interpretation: they never make one control "satisfy" another.

Nothing in a catalogue is a compliance verdict. An assessment is an auditor's evaluation.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.core.compliance import (
    GLOBAL_CLASSES,
    Completeness,
    ContentClass,
    ControlKind,
    MappingRelation,
    VerificationStatus,
)
from app.db.base import utcnow
from app.models.compliance import (
    ComplianceCatalog,
    ComplianceCatalogControl,
    ComplianceCatalogEvent,
    ComplianceMapping,
)

BUNDLE_PATH = Path(__file__).with_name("official_catalogs.json")
ORG_IMPORT_CLASSES = frozenset({ContentClass.LICENSED, ContentClass.CLIENT_PROVIDED})
MAX_CONTROLS = 5000


class CatalogError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail


@lru_cache(maxsize=1)
def official_bundle() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(BUNDLE_PATH.read_text(encoding="utf-8"))
    return data


_CATALOG_FIELDS = (
    "framework",
    "name",
    "version",
    "language",
    "content_class",
    "publisher",
    "source_url",
    "source_document",
    "source_sha256",
    "source_retrieved_at",
    "published_on",
    "licence",
    "usage_rights",
    "text_included",
    "verification_status",
    "verification_note",
    "completeness",
    "completeness_note",
    "requires_human_interpretation",
)
_CONTROL_FIELDS = (
    "control_id",
    "parent_control_id",
    "position",
    "kind",
    "title",
    "body",
    "title_translations",
    "requires_interpretation",
    "source_ref",
)


def content_sha256(entry: dict[str, Any]) -> str:
    """SHA-256 of the canonical JSON of a catalogue and its controls."""
    canonical = {
        "catalog": {k: entry.get(k) for k in _CATALOG_FIELDS},
        "controls": [{k: c.get(k) for k in _CONTROL_FIELDS} for c in entry["controls"]],
    }
    raw = json.dumps(canonical, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _validate(entry: dict[str, Any]) -> None:
    try:
        ContentClass(entry["content_class"])
        VerificationStatus(entry["verification_status"])
        Completeness(entry["completeness"])
    except ValueError as exc:
        raise CatalogError("compliance.catalog_invalid", str(exc)) from None
    controls = entry["controls"]
    if not controls or len(controls) > MAX_CONTROLS:
        raise CatalogError("compliance.catalog_invalid", "1 to 5000 controls")
    ids = [c["control_id"] for c in controls]
    if len(set(ids)) != len(ids):
        raise CatalogError("compliance.catalog_invalid", "duplicate control identifiers")
    known = set(ids)
    for c in controls:
        ControlKind(c["kind"])
        if c.get("parent_control_id") and c["parent_control_id"] not in known:
            raise CatalogError("compliance.catalog_invalid", f"unknown parent of {c['control_id']}")
        if not entry["text_included"] and (c.get("title") or c.get("body")):
            # Licensed text stays out of the platform unless the importer holds the right.
            raise CatalogError("compliance.licensed_text", c["control_id"])


def _insert(
    db: Session,
    entry: dict[str, Any],
    *,
    organization_id: uuid.UUID | None,
    actor: uuid.UUID | None,
    event: str,
    details: dict[str, Any],
    read_at: datetime | None = None,
) -> tuple[ComplianceCatalog, bool]:
    """Insert a catalogue revision unless the same content is already the latest one."""
    _validate(entry)
    sha = content_sha256(entry)
    same = (
        ComplianceCatalog.framework == entry["framework"],
        ComplianceCatalog.version == entry["version"],
        ComplianceCatalog.language == entry["language"],
        ComplianceCatalog.content_class == entry["content_class"],
        ComplianceCatalog.organization_id.is_not_distinct_from(organization_id),
    )
    latest = db.scalar(
        select(ComplianceCatalog).where(*same).order_by(ComplianceCatalog.revision.desc()).limit(1)
    )
    if latest is not None and latest.content_sha256 == sha:
        return latest, False
    retrieved = entry.get("source_retrieved_at")
    catalog = ComplianceCatalog(
        **{k: entry.get(k) for k in _CATALOG_FIELDS if k != "source_retrieved_at"},
        source_retrieved_at=_parse_time(retrieved) if retrieved else read_at,
        organization_id=organization_id,
        revision=(latest.revision + 1) if latest else 1,
        content_sha256=sha,
        supersedes_id=latest.id if latest else None,
        imported_by_user_id=actor,
        imported_at=utcnow(),
    )
    db.add(catalog)
    db.flush()
    db.add_all(
        ComplianceCatalogControl(catalog_id=catalog.id, **{k: c.get(k) for k in _CONTROL_FIELDS})
        for c in entry["controls"]
    )
    db.add(
        ComplianceCatalogEvent(
            catalog_id=catalog.id,
            organization_id=organization_id,
            kind=event,
            actor_user_id=actor,
            details={**details, "content_sha256": sha, "revision": catalog.revision},
        )
    )
    db.flush()
    return catalog, True


def _parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def seed_official(db: Session) -> dict[str, int]:
    """Load the committed official bundle. Idempotent: an unchanged catalogue is skipped,
    a changed one becomes a new revision that supersedes the previous one."""
    bundle = official_bundle()
    added = skipped = 0
    for entry in bundle["catalogs"]:
        if ContentClass(entry["content_class"]) not in GLOBAL_CLASSES:
            raise CatalogError("compliance.catalog_invalid", "the bundle holds global catalogues")
        _, created = _insert(
            db,
            entry,
            organization_id=None,
            actor=None,
            event="imported",
            details={
                "bundle_version": bundle["bundle_version"],
                "verification_method": entry.get("verification_method"),
                "source_sha256_ro": entry.get("source_sha256_ro"),
                "eli": entry.get("eli"),
            },
        )
        added += created
        skipped += not created
    return {"added": added, "unchanged": skipped}


def import_org_catalog(
    db: Session,
    organization_id: uuid.UUID,
    actor: uuid.UUID,
    entry: dict[str, Any],
    *,
    read_at: datetime | None = None,
) -> tuple[ComplianceCatalog, bool]:
    """An organisation's own LICENSED or CLIENT_PROVIDED catalogue. Always UNVERIFIED:
    the platform has not checked it against a source it holds. ``read_at``: when the file
    named by ``source_sha256`` was read (not part of the content: the same file imported
    again adds nothing)."""
    cls = ContentClass(entry["content_class"])
    if cls not in ORG_IMPORT_CLASSES:
        raise CatalogError("compliance.catalog_class_not_allowed", cls.value)
    attestation = (entry.get("licence_attestation") or "").strip()
    if cls == ContentClass.LICENSED and len(attestation) < 20:
        raise CatalogError("compliance.licence_attestation_required")
    entry = {**entry, "verification_status": VerificationStatus.UNVERIFIED.value}
    return _insert(
        db,
        entry,
        organization_id=organization_id,
        actor=actor,
        event="imported",
        details={"licence_attestation": attestation or None},
        read_at=read_at,
    )


def visible(
    db: Session, org_ids: list[uuid.UUID], *, platform_admin: bool = False
) -> Select[ComplianceCatalog]:
    """Catalogues a caller may see: the global ones and their organisations' own."""
    stmt = select(ComplianceCatalog)
    if not platform_admin:
        stmt = stmt.where(
            ComplianceCatalog.organization_id.is_(None)
            | ComplianceCatalog.organization_id.in_(org_ids)
        )
    return stmt


def effective_status(db: Session, catalog: ComplianceCatalog) -> str:
    """The import status, or the latest review event."""
    event = db.scalar(
        select(ComplianceCatalogEvent)
        .where(
            ComplianceCatalogEvent.catalog_id == catalog.id,
            ComplianceCatalogEvent.kind == "reviewed",
        )
        .order_by(ComplianceCatalogEvent.at.desc(), ComplianceCatalogEvent.id.desc())
        .limit(1)
    )
    return str(event.details["status"]) if event else catalog.verification_status


def review(
    db: Session, catalog: ComplianceCatalog, actor: uuid.UUID, status: str, note: str
) -> ComplianceCatalogEvent:
    """Platform review of a global catalogue (or an organisation's review of its own).
    VERIFIED needs a recorded source hash; REJECTED withdraws it from new assessments."""
    target = VerificationStatus(status)
    if target == VerificationStatus.VERIFIED and not (
        catalog.source_sha256 and catalog.source_retrieved_at
    ):
        raise CatalogError("compliance.verification_needs_source")
    if len(note.strip()) < 10:
        raise CatalogError("compliance.review_note_required")
    event = ComplianceCatalogEvent(
        catalog_id=catalog.id,
        organization_id=catalog.organization_id,
        kind="reviewed",
        actor_user_id=actor,
        details={"status": target.value, "note": note.strip()},
    )
    db.add(event)
    db.flush()
    return event


def latest_official(db: Session, framework: str, control_id: str) -> ComplianceCatalog | None:
    """The newest global catalogue of a framework that holds the control and was not
    rejected: what an assessment made with the built-in list refers to. A list that
    belongs to an organisation is referred to only when the audit uses it (Sprint 17)."""
    rows = db.scalars(
        select(ComplianceCatalog)
        .join(ComplianceCatalogControl, ComplianceCatalogControl.catalog_id == ComplianceCatalog.id)
        .where(
            ComplianceCatalog.framework == framework,
            ComplianceCatalogControl.control_id == control_id,
            ComplianceCatalog.organization_id.is_(None),
        )
        .order_by(ComplianceCatalog.imported_at.desc(), ComplianceCatalog.revision.desc())
    )
    for row in rows:
        if effective_status(db, row) != VerificationStatus.REJECTED.value:
            return row
    return None


def add_mapping(
    db: Session,
    *,
    organization_id: uuid.UUID | None,
    actor: uuid.UUID,
    from_catalog: ComplianceCatalog,
    from_control: str,
    to_catalog: ComplianceCatalog,
    to_control: str,
    relation: str,
    rationale: str,
    content_class: str = ContentClass.INTERNAL_MAPPING.value,
) -> ComplianceMapping:
    MappingRelation(relation)
    if content_class not in (ContentClass.INTERNAL_MAPPING, ContentClass.CLIENT_PROVIDED):
        raise CatalogError("compliance.mapping_class_not_allowed", content_class)
    if from_catalog.id == to_catalog.id:
        raise CatalogError("compliance.mapping_same_catalog")
    for cat, ctl in ((from_catalog, from_control), (to_catalog, to_control)):
        found = db.scalar(
            select(func.count())
            .select_from(ComplianceCatalogControl)
            .where(
                ComplianceCatalogControl.catalog_id == cat.id,
                ComplianceCatalogControl.control_id == ctl,
            )
        )
        if not found:
            raise CatalogError("compliance.unknown_control", f"{cat.framework} {ctl}")
    row = ComplianceMapping(
        organization_id=organization_id,
        content_class=content_class,
        from_catalog_id=from_catalog.id,
        from_control_id=from_control,
        to_catalog_id=to_catalog.id,
        to_control_id=to_control,
        relation=relation,
        rationale=rationale.strip(),
        # A correspondence between frameworks is always an interpretation.
        requires_interpretation=True,
        created_by_user_id=actor,
        created_at=utcnow(),
    )
    db.add(row)
    db.flush()
    return row
