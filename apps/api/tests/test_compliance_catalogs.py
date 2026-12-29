"""Versioned compliance catalogues with provenance and rights (Sprint 06.1, R25)."""

from __future__ import annotations

import copy
import json
import uuid
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.rbac import OrganizationKind, Role
from app.models.compliance import (
    ComplianceCatalog,
    ComplianceCatalogControl,
    ComplianceCatalogEvent,
)
from app.services.compliance import catalogs as cat
from app.services.reports import snapshot as snap
from tests.conftest import owner_role
from tests.test_audits import privileged  # noqa: F401
from tests.test_reports import Rep, cloud, eng, rep  # noqa: F401

LICENSED_KEYS = {"iso_27001", "iso_27002", "cis_controls"}


def seeded(db: Session) -> dict[str, ComplianceCatalog]:
    cat.seed_official(db)
    rows = db.scalars(select(ComplianceCatalog).where(ComplianceCatalog.organization_id.is_(None)))
    return {r.framework: r for r in rows}


def licensed_body(**over: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "framework": "iso_27001",
        "name": "ISO/IEC 27001 (our licensed copy)",
        "version": "2022",
        "language": "en",
        "content_class": "LICENSED",
        "publisher": "ISO/IEC",
        "source_url": "https://www.iso.org/standard/27001",
        "licence": "Single-site licence held by the client",
        "usage_rights": "Internal use by the licensee only.",
        "licence_attestation": "We hold licence no. 123 for ISO/IEC 27001:2022, internal use.",
        "text_included": True,
        "completeness": "PARTIAL",
        "controls": [
            {"control_id": "A.5.1", "title": "Licensed title from our own copy"},
            {"control_id": "A.8.24", "title": "Another licensed title"},
        ],
    }
    body.update(over)
    return body


# --- the committed bundle -------------------------------------------------------------------


def test_bundle_provenance_and_rights() -> None:
    bundle = cat.official_bundle()
    by_key = {c["framework"]: c for c in bundle["catalogs"]}
    legacy = {f["key"]: f for f in snap.load_catalog()["frameworks"]}
    assert set(by_key) == set(legacy)  # every framework of the report catalogue
    for key, entry in by_key.items():
        assert entry["licence"] and entry["usage_rights"] and entry["source_url"]
        assert [c["control_id"] for c in entry["controls"]] == [
            c["id"] for c in legacy[key]["controls"]
        ]
        if key in LICENSED_KEYS:
            # Licensed standards: identifiers only, never a title or text.
            assert entry["text_included"] is False
            assert entry["completeness"] == "IDENTIFIERS_ONLY"
            assert entry["verification_status"] == "UNVERIFIED"
            assert all(c["title"] is None and c["body"] is None for c in entry["controls"])
            assert all(not c["title_translations"] for c in entry["controls"])
        else:
            assert entry["verification_status"] == "VERIFIED"
            assert len(entry["source_sha256"]) == 64 and entry["source_retrieved_at"]
            assert entry["verification_method"].startswith("automated")
    # Legal acts are normative and need interpretation; NIST CSF outcomes are not.
    assert {c["kind"] for c in by_key["gdpr"]["controls"]} == {"NORMATIVE"}
    assert by_key["nis2"]["requires_human_interpretation"] is True
    assert "transposing law" in by_key["nis2"]["completeness_note"]
    assert {c["kind"] for c in by_key["nist_csf"]["controls"]} == {"RECOMMENDATION"}
    assert {c["kind"] for c in by_key["owasp_top10"]["controls"]} == {"INFORMATIVE"}
    # Newer editions are reported, not silently ignored.
    assert "5.0.0" in by_key["owasp_asvs"]["verification_note"]
    assert "2025" in by_key["owasp_top10"]["verification_note"]
    # NIS2 Article 21(2) points carry the Official Journal wording.
    point_j = next(c for c in by_key["nis2"]["controls"] if c["control_id"] == "Art. 21(2)(j)")
    assert point_j["title"].startswith("the use of multi-factor authentication")
    assert point_j["title_translations"]["ro"].startswith("utilizarea de soluții")


def test_no_licensed_text_anywhere_in_the_bundle() -> None:
    raw = json.dumps(cat.official_bundle(), ensure_ascii=False)
    # Two well-known ISO/IEC 27001:2022 Annex A control titles must not be reproduced.
    for title in ("Policies for information security", "Use of cryptography"):
        assert title not in raw


# --- seeding --------------------------------------------------------------------------------


def test_seed_is_idempotent_and_records_provenance(db: Session) -> None:
    first = cat.seed_official(db)
    assert first == {"added": 8, "unchanged": 0}
    assert cat.seed_official(db) == {"added": 0, "unchanged": 8}
    rows = seeded(db)
    nist = rows["nist_csf"]
    assert nist.revision == 1 and nist.content_class == "OFFICIAL"
    assert nist.verification_status == "VERIFIED" and nist.source_sha256
    assert nist.content_sha256 == cat.content_sha256(
        next(c for c in cat.official_bundle()["catalogs"] if c["framework"] == "nist_csf")
    )
    event = db.scalar(
        select(ComplianceCatalogEvent).where(ComplianceCatalogEvent.catalog_id == nist.id)
    )
    assert event is not None and event.kind == "imported"
    assert event.details["bundle_version"] == "official-catalogs/1"
    iso = rows["iso_27001"]
    titles = db.scalars(
        select(ComplianceCatalogControl.title).where(ComplianceCatalogControl.catalog_id == iso.id)
    )
    assert set(titles) == {None}


def test_changed_bundle_makes_a_new_revision(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    old = seeded(db)["owasp_top10"]
    bundle = copy.deepcopy(cat.official_bundle())
    top10 = next(c for c in bundle["catalogs"] if c["framework"] == "owasp_top10")
    top10["controls"][0]["title_translations"] = {"ro": "Control de acces defectuos"}
    monkeypatch.setattr(cat, "official_bundle", lambda: bundle)
    assert cat.seed_official(db) == {"added": 1, "unchanged": 7}
    new = db.scalar(
        select(ComplianceCatalog).where(
            ComplianceCatalog.framework == "owasp_top10", ComplianceCatalog.revision == 2
        )
    )
    assert new is not None and new.supersedes_id == old.id
    assert new.content_sha256 != old.content_sha256


def test_licensed_text_is_refused_by_the_service(db: Session) -> None:
    bundle = copy.deepcopy(cat.official_bundle())
    iso = next(c for c in bundle["catalogs"] if c["framework"] == "iso_27001")
    iso["controls"][0]["title"] = "copied text"
    with pytest.raises(cat.CatalogError) as exc:
        cat._insert(db, iso, organization_id=None, actor=None, event="imported", details={})
    assert exc.value.code == "compliance.licensed_text"


# --- database guarantees --------------------------------------------------------------------


def test_catalogues_are_append_only(db: Session) -> None:
    rows = seeded(db)
    cid = str(rows["nist_csf"].id)
    for stmt in (
        "UPDATE compliance_catalogs SET verification_status = 'REJECTED' WHERE id = :id",
        "DELETE FROM compliance_catalog_controls WHERE catalog_id = :id",
        "UPDATE compliance_catalog_controls SET title = 'x' WHERE catalog_id = :id",
    ):
        with pytest.raises(DBAPIError, match="permission denied"), db.begin_nested():
            db.execute(text(stmt), {"id": cid})
    with owner_role(db):
        for stmt in (
            "UPDATE compliance_catalogs SET verification_status = 'REJECTED' WHERE id = :id",
            "DELETE FROM compliance_catalog_events WHERE catalog_id = :id",
        ):
            with pytest.raises(DBAPIError) as exc, db.begin_nested():
                db.execute(text(stmt), {"id": cid})
            assert "permission denied" not in str(exc.value)


def test_db_refuses_title_in_an_identifiers_only_catalogue(db: Session) -> None:
    iso = seeded(db)["iso_27001"]
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(
            text(
                "INSERT INTO compliance_catalog_controls (id, catalog_id, control_id, position, "
                "kind, title, title_translations, requires_interpretation) VALUES "
                "(:id, :c, 'A.9.99', 999, 'NORMATIVE', 'copied text', '{}', true)"
            ),
            {"id": str(uuid.uuid4()), "c": str(iso.id)},
        )


# --- API ------------------------------------------------------------------------------------


@pytest.fixture
def orgs(make_org, privileged):  # type: ignore[no-untyped-def]  # noqa: F811
    a, b = make_org(OrganizationKind.CLIENT), make_org(OrganizationKind.CLIENT)
    return {
        "a": a,
        "b": b,
        "admin_a": privileged(a, Role.CLIENT_ADMIN),
        "user_a": privileged(a, Role.CLIENT_USER),
        "admin_b": privileged(b, Role.CLIENT_ADMIN),
        "platform": privileged(None, None, platform_admin=True),
    }


def test_org_import_is_private_to_the_org(db: Session, orgs: dict[str, Any]) -> None:
    seeded(db)
    a = orgs["a"]
    url = f"/organizations/{a.id}/compliance/catalogs"
    r = orgs["admin_a"].post(url, json=licensed_body())
    assert r.status_code == 201, r.text
    created = r.json()
    assert created["organization_id"] == str(a.id)
    assert created["verification_status"] == "UNVERIFIED"  # never verified by an import
    assert created["content_class"] == "LICENSED" and created["control_count"] == 2
    # Same content again: no new revision.
    again = orgs["admin_a"].post(url, json=licensed_body())
    assert again.status_code == 201 and again.json()["id"] == created["id"]

    mine = {c["id"] for c in orgs["admin_a"].get("/compliance/catalogs").json()}
    theirs = {c["id"] for c in orgs["admin_b"].get("/compliance/catalogs").json()}
    assert created["id"] in mine and created["id"] not in theirs
    assert len(theirs) == 8  # the global ones
    assert orgs["admin_b"].get(f"/compliance/catalogs/{created['id']}").status_code == 404
    detail = orgs["user_a"].get(f"/compliance/catalogs/{created['id']}").json()
    assert detail["controls"][0]["title"] == "Licensed title from our own copy"
    assert detail["events"][0]["details"]["licence_attestation"].startswith("We hold")


def test_org_import_rules(orgs: dict[str, Any]) -> None:
    a = orgs["a"]
    url = f"/organizations/{a.id}/compliance/catalogs"
    admin = orgs["admin_a"]
    no_attest = admin.post(url, json=licensed_body(licence_attestation=None))
    assert no_attest.json()["error"]["code"] == "compliance.licence_attestation_required"
    official = admin.post(url, json=licensed_body(content_class="OFFICIAL"))
    assert official.json()["error"]["code"] == "compliance.catalog_class_not_allowed"
    text_without_right = admin.post(url, json=licensed_body(text_included=False))
    assert text_without_right.json()["error"]["code"] == "compliance.licensed_text"
    duplicate = licensed_body(controls=[{"control_id": "X"}, {"control_id": "X"}])
    assert admin.post(url, json=duplicate).status_code == 422
    # Only the organisation's administrator; another organisation does not even see it.
    assert orgs["user_a"].post(url, json=licensed_body()).status_code == 404
    assert orgs["admin_b"].post(url, json=licensed_body()).status_code == 404
    client_own = licensed_body(
        content_class="CLIENT_PROVIDED", licence_attestation=None, framework="acme_policy"
    )
    assert admin.post(url, json=client_own).status_code == 201


def test_review_is_an_event(db: Session, orgs: dict[str, Any]) -> None:
    top10 = seeded(db)["owasp_top10"]
    url = f"/compliance/catalogs/{top10.id}/review"
    body = {"status": "REJECTED", "note": "Superseded by the 2025 edition for new work."}
    assert orgs["admin_a"].post(url, json=body).status_code == 403
    r = orgs["platform"].post(url, json=body)
    assert r.status_code == 200, r.text
    assert r.json()["effective_status"] == "REJECTED"
    assert r.json()["verification_status"] == "VERIFIED"  # the import record is unchanged
    # A rejected catalogue is not offered for new assessments.
    assert cat.latest_official(db, "owasp_top10", "A01:2021") is None
    # An organisation's own catalogue cannot become VERIFIED without a source hash.
    own = (
        orgs["admin_a"]
        .post(f"/organizations/{orgs['a'].id}/compliance/catalogs", json=licensed_body())
        .json()
    )
    bad = orgs["admin_a"].post(
        f"/compliance/catalogs/{own['id']}/review",
        json={"status": "VERIFIED", "note": "Checked against our copy."},
    )
    assert bad.json()["error"]["code"] == "compliance.verification_needs_source"


def test_mappings_need_interpretation_and_stay_in_the_tenant(
    db: Session, orgs: dict[str, Any]
) -> None:
    rows = seeded(db)
    a = orgs["a"]
    own = (
        orgs["admin_a"]
        .post(f"/organizations/{a.id}/compliance/catalogs", json=licensed_body())
        .json()
    )
    body = {
        "organization_id": str(a.id),
        "from_catalog_id": own["id"],
        "from_control_id": "A.8.24",
        "to_catalog_id": str(rows["owasp_asvs"].id),
        "to_control_id": "V6",
        "relation": "RELATED",
        "rationale": "Both concern cryptography; scope differs, needs review.",
    }
    r = orgs["admin_a"].post("/compliance/mappings", json=body)
    assert r.status_code == 201, r.text
    assert r.json()["requires_interpretation"] is True
    assert r.json()["content_class"] == "INTERNAL_MAPPING"
    assert orgs["admin_b"].get("/compliance/mappings").json() == []
    stolen = {**body, "organization_id": str(orgs["b"].id)}
    assert orgs["admin_b"].post("/compliance/mappings", json=stolen).status_code == 404
    unknown = {**body, "to_control_id": "V99"}
    assert orgs["admin_a"].post("/compliance/mappings", json=unknown).status_code == 422
    short = {**body, "rationale": "same"}
    assert orgs["admin_a"].post("/compliance/mappings", json=short).status_code == 422
    global_map = {
        **body,
        "organization_id": None,
        "from_catalog_id": str(rows["nist_csf"].id),
        "from_control_id": "PR.DS",
    }
    assert orgs["admin_a"].post("/compliance/mappings", json=global_map).status_code == 403
    assert orgs["platform"].post("/compliance/mappings", json=global_map).status_code == 201


def test_assessment_refers_to_the_versioned_catalogue(rep: Rep, db: Session) -> None:  # noqa: F811
    rows = seeded(db)
    url = f"/audits/{rep.audit_id}/compliance/assessments"
    body = {
        "framework": "nist_csf",
        "control_id": "PR.DS",
        "status": "PARTIALLY_COMPLIANT",
        "justification": "Encryption at rest is enabled for most stores, not all.",
        "recommendation": "Enable it for the two remaining stores.",
        "observations": [
            {
                "method": "inspection",
                "observed_on": "2026-01-15",
                "who": "Storage console",
                "text": "Two of nine stores show encryption as disabled.",
            }
        ],
    }
    r = rep.e.lead.post(url, json=body)
    assert r.status_code == 201, r.text
    assert r.json()["catalog_id"] == str(rows["nist_csf"].id)
