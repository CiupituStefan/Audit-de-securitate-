"""Questionnaire templates (Sprint 08): authoring, versioning, publication.

A template belongs to a provider organisation. Authoring is an organisation-level right
(``questionnaire:manage`` of an ``org_admin`` / ``lead_auditor`` membership in that
provider organisation). Each template has at most one DRAFT version; publishing
validates the definition completely (structure, condition grammar, control identifiers
against the versioned compliance catalogue), stores its SHA-256 and freezes it
(database trigger). A new draft starts as a copy of the latest version.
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

from app.core.questionnaires import DefinitionError, TemplateVersionStatus, validate_definition
from app.db.base import utcnow
from app.models import (
    QuestionnaireControlLink,
    QuestionnaireTemplate,
    QuestionnaireTemplateEvent,
    QuestionnaireTemplateVersion,
)
from app.services.operations.common import check_version, err
from app.services.reports import snapshot as snap

STARTER_PATH = Path(__file__).with_name("starter_template.json")


@cache
def starter_definition() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(STARTER_PATH.read_text(encoding="utf-8"))
    return data


def known_controls() -> dict[str, set[str]]:
    return {
        fw["key"]: {c["id"] for c in fw["controls"]} for fw in snap.load_catalog()["frameworks"]
    }


def definition_hash(definition: dict[str, Any]) -> str:
    return hashlib.sha256(snap.canonical(definition).encode("utf-8")).hexdigest()


def check(definition: Any) -> list[dict[str, Any]]:
    """Full validation; raises an AppError (422) naming the offending element."""
    try:
        return validate_definition(definition, known_controls())
    except DefinitionError as e:
        raise err(e.code, status.HTTP_422_UNPROCESSABLE_CONTENT, where=e.where) from None


def _event(
    db: Session,
    template: QuestionnaireTemplate,
    action: str,
    actor: uuid.UUID,
    version: QuestionnaireTemplateVersion | None = None,
    *,
    from_status: str | None = None,
    to_status: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        QuestionnaireTemplateEvent(
            template_id=template.id,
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
) -> tuple[QuestionnaireTemplate, QuestionnaireTemplateVersion]:
    if from_starter:
        definition = copy.deepcopy(starter_definition())
    if definition is None:
        definition = {
            "title": {"ro": name, "en": name},
            "sections": [
                {
                    "key": "general",
                    "title": {"ro": "General", "en": "General"},
                    "questions": [
                        {
                            "key": "q1",
                            "type": "yes_no_na",
                            "text": {"ro": "Întrebare nouă", "en": "New question"},
                            "required": False,
                        }
                    ],
                }
            ],
        }
    check(definition)
    template = QuestionnaireTemplate(organization_id=org_id, name=name, created_by_user_id=actor)
    db.add(template)
    db.flush()
    version = QuestionnaireTemplateVersion(
        template_id=template.id,
        organization_id=org_id,
        number=1,
        status=TemplateVersionStatus.DRAFT,
        definition=definition,
        revision=1,
        created_by_user_id=actor,
    )
    db.add(version)
    db.flush()
    _event(
        db,
        template,
        "create",
        actor,
        version,
        to_status=TemplateVersionStatus.DRAFT.value,
        details={"from_starter": from_starter},
    )
    return template, version


def versions(db: Session, template_id: uuid.UUID) -> list[QuestionnaireTemplateVersion]:
    return list(
        db.scalars(
            select(QuestionnaireTemplateVersion)
            .where(QuestionnaireTemplateVersion.template_id == template_id)
            .order_by(QuestionnaireTemplateVersion.number.desc())
        )
    )


def save_draft(
    db: Session,
    template: QuestionnaireTemplate,
    version: QuestionnaireTemplateVersion,
    actor: uuid.UUID,
    definition: dict[str, Any],
    expected_revision: int | None,
) -> QuestionnaireTemplateVersion:
    if version.status != TemplateVersionStatus.DRAFT:
        raise err("questionnaire.version_frozen")
    check_version(version.revision, expected_revision)
    questions = check(definition)
    version.definition = definition
    version.revision += 1
    _event(
        db,
        template,
        "save",
        actor,
        version,
        details={"revision": version.revision, "questions": len(questions)},
    )
    db.flush()
    return version


def publish(
    db: Session,
    template: QuestionnaireTemplate,
    version: QuestionnaireTemplateVersion,
    actor: uuid.UUID,
    expected_revision: int | None,
) -> QuestionnaireTemplateVersion:
    if template.archived:
        raise err("questionnaire.template_archived")
    if version.status != TemplateVersionStatus.DRAFT:
        raise err("questionnaire.version_frozen")
    check_version(version.revision, expected_revision)
    questions = check(version.definition)
    version.status = TemplateVersionStatus.PUBLISHED
    version.definition_sha256 = definition_hash(version.definition)
    version.published_at = utcnow()
    version.published_by_user_id = actor
    for q in questions:
        for c in q.get("controls", []):
            db.add(
                QuestionnaireControlLink(
                    version_id=version.id,
                    organization_id=version.organization_id,
                    question_key=q["key"],
                    framework=c["framework"],
                    control_id=c["control_id"],
                )
            )
    _event(
        db,
        template,
        "publish",
        actor,
        version,
        from_status=TemplateVersionStatus.DRAFT.value,
        to_status=TemplateVersionStatus.PUBLISHED.value,
        details={"sha256": version.definition_sha256, "questions": len(questions)},
    )
    db.flush()
    return version


def retire(
    db: Session,
    template: QuestionnaireTemplate,
    version: QuestionnaireTemplateVersion,
    actor: uuid.UUID,
) -> QuestionnaireTemplateVersion:
    if version.status != TemplateVersionStatus.PUBLISHED:
        raise err("questionnaire.not_published")
    version.status = TemplateVersionStatus.RETIRED
    version.retired_at = utcnow()
    _event(
        db,
        template,
        "retire",
        actor,
        version,
        from_status=TemplateVersionStatus.PUBLISHED.value,
        to_status=TemplateVersionStatus.RETIRED.value,
    )
    db.flush()
    return version


def new_draft(
    db: Session, template: QuestionnaireTemplate, actor: uuid.UUID
) -> QuestionnaireTemplateVersion:
    """A new DRAFT copied from the latest version (one draft at a time)."""
    if template.archived:
        raise err("questionnaire.template_archived")
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"qtpl:{template.id}", 0))))
    existing = versions(db, template.id)
    if any(v.status == TemplateVersionStatus.DRAFT for v in existing):
        raise err("questionnaire.draft_exists")
    latest = existing[0]
    version = QuestionnaireTemplateVersion(
        template_id=template.id,
        organization_id=template.organization_id,
        number=latest.number + 1,
        status=TemplateVersionStatus.DRAFT,
        definition=copy.deepcopy(latest.definition),
        revision=1,
        created_by_user_id=actor,
    )
    db.add(version)
    db.flush()
    _event(
        db,
        template,
        "new_version",
        actor,
        version,
        to_status=TemplateVersionStatus.DRAFT.value,
        details={"from_number": latest.number},
    )
    return version


def archive(db: Session, template: QuestionnaireTemplate, actor: uuid.UUID) -> None:
    if template.archived:
        return
    template.archived = True
    _event(db, template, "archive", actor)
    db.flush()


def history(db: Session, template_id: uuid.UUID) -> list[QuestionnaireTemplateEvent]:
    return list(
        db.scalars(
            select(QuestionnaireTemplateEvent)
            .where(QuestionnaireTemplateEvent.template_id == template_id)
            .order_by(QuestionnaireTemplateEvent.created_at, QuestionnaireTemplateEvent.id)
        )
    )


def questions_of(version: QuestionnaireTemplateVersion) -> list[dict[str, Any]]:
    """Ordered questions of a stored (already validated) definition."""
    out: list[dict[str, Any]] = []
    for s in version.definition["sections"]:
        for q in s["questions"]:
            out.append({**q, "section": s["key"], "position": len(out)})
    return out
