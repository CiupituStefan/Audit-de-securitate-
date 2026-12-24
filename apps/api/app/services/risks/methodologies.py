"""Risk methodologies (Sprint 09): authoring, versioning, publication.

Same life cycle as questionnaire templates (Sprint 08): a methodology belongs to a
provider organisation; authoring is the organisation-level right ``risk:manage``
(``org_admin`` / ``lead_auditor``); each methodology has at most one DRAFT version;
publishing validates the definition, stores its SHA-256 and freezes it (database
trigger); a new draft starts as a copy of the latest version.
"""

from __future__ import annotations

import copy
import hashlib
import json
import uuid
from functools import cache
from pathlib import Path
from typing import Any

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.risks import MethodologyError, MethodologyStatus, validate_methodology
from app.db.base import utcnow
from app.models import RiskMethodology, RiskMethodologyEvent, RiskMethodologyVersion
from app.services.operations.common import check_version, err
from app.services.reports import snapshot as snap

STARTER_PATH = Path(__file__).with_name("starter_methodology.json")


@cache
def _starter() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(STARTER_PATH.read_text(encoding="utf-8"))
    return data


def starter_definition() -> dict[str, Any]:
    return copy.deepcopy(_starter())


def definition_hash(definition: dict[str, Any]) -> str:
    return hashlib.sha256(snap.canonical(definition).encode("utf-8")).hexdigest()


def check(definition: Any) -> None:
    try:
        validate_methodology(definition)
    except MethodologyError as e:
        raise err(e.code, status.HTTP_422_UNPROCESSABLE_CONTENT, where=e.where) from None


def _event(
    db: Session,
    m: RiskMethodology,
    action: str,
    actor: uuid.UUID,
    version: RiskMethodologyVersion | None = None,
    *,
    from_status: str | None = None,
    to_status: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        RiskMethodologyEvent(
            methodology_id=m.id,
            version_id=version.id if version else None,
            action=action,
            actor_user_id=actor,
            actor_side="provider",
            from_status=from_status,
            to_status=to_status,
            details=details or {},
        )
    )


def create(
    db: Session,
    org_id: uuid.UUID,
    actor: uuid.UUID,
    *,
    name: str,
    definition: dict[str, Any] | None,
    from_starter: bool,
) -> tuple[RiskMethodology, RiskMethodologyVersion]:
    if from_starter or definition is None:
        definition = starter_definition()
        if not from_starter:
            definition["title"] = {"ro": name, "en": name}
            definition.pop("description", None)
    check(definition)
    m = RiskMethodology(organization_id=org_id, name=name, created_by_user_id=actor)
    db.add(m)
    db.flush()
    v = RiskMethodologyVersion(
        methodology_id=m.id,
        organization_id=org_id,
        number=1,
        status=MethodologyStatus.DRAFT,
        definition=definition,
        revision=1,
        created_by_user_id=actor,
    )
    db.add(v)
    db.flush()
    _event(
        db,
        m,
        "create",
        actor,
        v,
        to_status=MethodologyStatus.DRAFT.value,
        details={"from_starter": from_starter},
    )
    return m, v


def versions(db: Session, methodology_id: uuid.UUID) -> list[RiskMethodologyVersion]:
    return list(
        db.scalars(
            select(RiskMethodologyVersion)
            .where(RiskMethodologyVersion.methodology_id == methodology_id)
            .order_by(RiskMethodologyVersion.number.desc())
        )
    )


def save_draft(
    db: Session,
    m: RiskMethodology,
    v: RiskMethodologyVersion,
    actor: uuid.UUID,
    definition: dict[str, Any],
    expected_revision: int | None,
) -> None:
    if m.archived:
        raise err("risk.methodology_archived")
    if v.status != MethodologyStatus.DRAFT:
        raise err("risk.version_frozen")
    check_version(v.revision, expected_revision)
    check(definition)
    v.definition = definition
    v.revision += 1
    _event(db, m, "save", actor, v, details={"revision": v.revision})
    db.flush()


def publish(
    db: Session,
    m: RiskMethodology,
    v: RiskMethodologyVersion,
    actor: uuid.UUID,
    expected_revision: int | None,
) -> None:
    if m.archived:
        raise err("risk.methodology_archived")
    if v.status != MethodologyStatus.DRAFT:
        raise err("risk.version_frozen")
    check_version(v.revision, expected_revision)
    check(v.definition)
    v.status = MethodologyStatus.PUBLISHED
    v.definition_sha256 = definition_hash(v.definition)
    v.published_at = utcnow()
    v.published_by_user_id = actor
    _event(
        db,
        m,
        "publish",
        actor,
        v,
        from_status=MethodologyStatus.DRAFT.value,
        to_status=MethodologyStatus.PUBLISHED.value,
        details={"sha256": v.definition_sha256},
    )
    db.flush()


def retire(db: Session, m: RiskMethodology, v: RiskMethodologyVersion, actor: uuid.UUID) -> None:
    if v.status != MethodologyStatus.PUBLISHED:
        raise err("risk.not_published")
    v.status = MethodologyStatus.RETIRED
    v.retired_at = utcnow()
    _event(
        db,
        m,
        "retire",
        actor,
        v,
        from_status=MethodologyStatus.PUBLISHED.value,
        to_status=MethodologyStatus.RETIRED.value,
    )
    db.flush()


def new_draft(db: Session, m: RiskMethodology, actor: uuid.UUID) -> RiskMethodologyVersion:
    if m.archived:
        raise err("risk.methodology_archived")
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"rmeth:{m.id}", 0))))
    existing = versions(db, m.id)
    if any(v.status == MethodologyStatus.DRAFT for v in existing):
        raise err("risk.draft_exists")
    latest = existing[0]
    v = RiskMethodologyVersion(
        methodology_id=m.id,
        organization_id=m.organization_id,
        number=latest.number + 1,
        status=MethodologyStatus.DRAFT,
        definition=copy.deepcopy(latest.definition),
        revision=1,
        created_by_user_id=actor,
    )
    db.add(v)
    db.flush()
    _event(
        db,
        m,
        "new_version",
        actor,
        v,
        to_status=MethodologyStatus.DRAFT.value,
        details={"from_number": latest.number},
    )
    return v


def archive(db: Session, m: RiskMethodology, actor: uuid.UUID) -> None:
    if m.archived:
        return
    m.archived = True
    _event(db, m, "archive", actor)
    db.flush()


def history(db: Session, methodology_id: uuid.UUID) -> list[RiskMethodologyEvent]:
    return list(
        db.scalars(
            select(RiskMethodologyEvent)
            .where(RiskMethodologyEvent.methodology_id == methodology_id)
            .order_by(RiskMethodologyEvent.created_at, RiskMethodologyEvent.id)
        )
    )
