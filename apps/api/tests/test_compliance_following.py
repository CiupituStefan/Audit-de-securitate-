"""Sprint 17 — compliance that can be proven and followed: frameworks of a scope without a
list (R91), an organisation's own lists (import, isolation, offers), conclusions with
sources, before completion, non-compliances in the client's list of problems to fix, the
client's page and the report.

Synthetic data only, through the HTTP API except the pure parsing rules, the report
rendering, the database-level checks and the evidence of the second audits.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.audit_domain import AuditStatus
from app.core.client_fixes import requirement_key
from app.core.rbac import OrganizationKind, Permission, Role, has_permission
from app.core.technical import EvidenceValidation
from app.models import (
    Audit,
    AuditControlList,
    ClientFixVerification,
    ComplianceAssessment,
    ComplianceAssessmentSource,
    ComplianceCatalog,
    TechnicalEvidence,
)
from app.services.compliance import importing, lists
from app.services.reports import templates as rtpl
from app.services.reports.render import render_html
from tests.conftest import LoggedIn, owner_role
from tests.test_audits import SCOPE, approve_scope, today
from tests.test_client_fixes import Fixes, cl, evidence, next_audit, other_firm, share  # noqa: F401
from tests.test_client_risks import code, kinds
from tests.test_library import ready, shared
from tests.test_library import share as share_document
from tests.test_questionnaires import (
    ans,
    fill,
    get,
    published,  # noqa: F401
    send,
)
from tests.test_reports import (  # noqa: F401
    Rep,
    act,
    cloud,
    confirm,
    decide_all,
    draft,
    eng,
    generate,
    new_report,
    pdf_text,
    privileged,
    rep,
    sandbox,
    to_audit_review,
)

WHY = "Checked with the administrator."
FIX = "Encrypt the backups and test a restore."
SEEN = {
    "method": "inspection",
    "observed_on": str(today() - timedelta(days=1)),
    "who": "Data centre, IT manager present",
    "text": "The backup server encrypts every volume; settings read on screen.",
}
CSV = """control_id,title,title_ro,description,parent,kind
G,Governance,Guvernanță,,,heading
G.1,ICT risk framework,Cadru de risc TIC,Own words of the firm.,G,requirement
G.2,Incident register,,,G,requirement
G.3,Exercises,,,G,recommendation
"""
ABOUT = {
    "framework": "dora",
    "name": "DORA checklist",
    "version": "2026.1",
    "language": "en",
    "content_class": "CLIENT_PROVIDED",
    "publisher": "Synthetic Audit",
    "source": "Own working document, chapter 2",
    "licence": "Own work",
    "usage_rights": "Written by the organisation; no external text is reproduced.",
    "complete": True,
}


def assess(s: LoggedIn, aid: str, control: str, to: str, framework: str = "nis2", **kw: Any) -> Any:
    body: dict[str, Any] = {
        "framework": framework,
        "control_id": control,
        "status": to,
        "applicable": to != "NOT_APPLICABLE",
        "justification": WHY,
    }
    if to in ("COMPLIANT", "PARTIALLY_COMPLIANT"):
        body["observations"] = [SEEN]
    if to in ("NON_COMPLIANT", "PARTIALLY_COMPLIANT"):
        body["recommendation"] = FIX
    return s.post(f"/audits/{aid}/compliance/assessments", json={**body, **kw})


def ok(r: Any, status: int = 201) -> Any:
    assert r.status_code == status, r.text
    return r.json()


def send_file(
    s: LoggedIn,
    org: Any,
    data: str | bytes = CSV,
    filename: str = "list.csv",
    dry_run: bool = False,
    **about: Any,
) -> Any:
    return s.post(
        f"/organizations/{org}/compliance/catalogs/import-file",
        files={"file": (filename, data.encode() if isinstance(data, str) else data, "text/csv")},
        data={"metadata": json.dumps({**ABOUT, **about}), "dry_run": str(dry_run).lower()},
    )


def frameworks(s: LoggedIn, aid: str) -> dict[str, Any]:
    return {f["key"]: f for f in ok(s.get(f"/audits/{aid}/compliance"), 200)}


def control(s: LoggedIn, aid: str, cid: str, framework: str = "nis2") -> Any:
    return s.get(
        f"/audits/{aid}/compliance/control", params={"framework": framework, "control_id": cid}
    )


def publish(r: Rep, **body: Any) -> tuple[str, str]:  # noqa: F811
    """A compliance report, from draft to publication."""
    if r.e.lead.get(f"/audits/{r.audit_id}").json()["status"] == "IN_PROGRESS":
        to_audit_review(r)
    rid = new_report(r, "compliance")
    vid = str(generate(r, rid, **body)["id"])
    ok(act(r, r.e.lead, rid, vid, "submit"), 200)
    decide_all(r, rid, vid)
    ok(act(r, r.e.lead, rid, vid, "complete_review"), 200)
    ok(act(r, r.reviewer, rid, vid, "approve", "Reviewed independently."), 200)
    ok(r.e.lead.post(f"{r.base}/{rid}/versions/{vid}/signature", json=confirm(r, rid, vid)), 200)
    ok(act(r, r.e.lead, rid, vid, "publish"), 200)
    return rid, vid


def complete(r: Rep) -> None:  # noqa: F811
    ok(
        r.reviewer.post(
            f"/audits/{r.audit_id}/transitions",
            json={"to_status": "COMPLETED", "reason": "Done here."},
        ),
        200,
    )


def second(r: Rep, db: Session) -> Rep:  # noqa: F811
    """Another audit of the same client by the same firm, with an approved scope."""
    aid = next_audit(r)
    approve_scope(r.e, aid)
    a = db.get(Audit, uuid.UUID(aid))
    assert a is not None
    a.status = AuditStatus.IN_PROGRESS
    db.commit()
    return Rep(r.e, aid, r.reviewer, {}, "")


def nis2(s: LoggedIn, aid: str) -> list[str]:
    r = s.get(f"/audits/{aid}/compliance/framework", params={"framework": "nis2"})
    return [c["id"] for c in ok(r, 200)["controls"] if not c["heading"]]


@pytest.fixture
def ids(rep: Rep) -> list[str]:  # noqa: F811
    return nis2(rep.e.lead, rep.audit_id)


# --------------------------------------------------------------------------- reading a file


def errors(data: str | bytes, name: str = "x.csv") -> list[tuple[int, str]]:
    raw = data.encode() if isinstance(data, str) else data
    return [(e.row, e.code) for e in importing.parse(raw, name).errors]


def test_a_file_is_data_and_nothing_else() -> None:
    p = importing.parse(CSV.encode("utf-8-sig"), "list.csv")
    assert not p.errors and [c["control_id"] for c in p.controls] == ["G", "G.1", "G.2", "G.3"]
    assert [c["kind"] for c in p.controls] == [
        "INFORMATIVE",
        "NORMATIVE",
        "NORMATIVE",
        "RECOMMENDATION",
    ]
    assert p.controls[1]["title_translations"] == {"ro": "Cadru de risc TIC"}
    # Semicolons, as a Romanian spreadsheet writes them, and the same content as JSON.
    assert errors(CSV.replace(",", ";")) == []
    rows = list(csv.DictReader(io.StringIO(CSV)))
    as_json = importing.parse(json.dumps({"controls": rows}).encode(), "list.JSON")
    assert not as_json.errors and as_json.controls == p.controls

    head = "control_id,title\n"
    for bad, expected in (
        ("", "empty"),
        ("   \n", "empty"),
        (head, "empty"),
        ("title\nx\n", "no_control_id"),
        ("control_id,macro\nA,x\n", "unknown_column"),
        ("control_id,control_id\nA,B\n", "column_twice"),
        (head + "A,b,c\n", "extra_cells"),
        (head + 'A,"b\n', "csv_malformed"),
        (head.encode() + b"A,\xff\xfe\n", "not_utf8"),
        (head.encode("utf-16"), "not_utf8"),
        (b"PK\x03\x04" + b"\x00" * 40, "no_control_id"),
        (head + "A,b\n" * 1 + "x" * importing.MAX_BYTES, "too_large"),
        (head + "".join(f"C{i},t\n" for i in range(importing.MAX_CONTROLS + 1)), "too_many"),
    ):
        got = errors(bad)
        assert len(got) == 1 and got[0][0] == 0, (bad[:40], got)
        if expected != "no_control_id":
            assert got[0][1] == expected, (bad[:40], got)
    for bad, expected in (
        ("{", "json_malformed"),
        ("[" * 200_000, "json_malformed"),
        ('{"a": 1}', "json_shape"),
        ('["A"]', "json_shape"),
        ("[]", "empty"),
        ('[{"control_id": "A", "$ref": "file:///etc/passwd"}]', "unknown_column"),
        ('[{"control_id": "A", "control_id": "B"}]', "column_twice"),
    ):
        assert errors(bad, "x.json") == [(0, expected)], bad[:40]
    # Row by row, with every error of the file at once.
    assert errors('[{"control_id": 5}, {"control_id": "A", "title": {}}]', "x.json") == [
        (1, "not_text"),
        (1, "control_id"),
        (2, "not_text"),
    ]
    rows_bad = (
        "control_id,title,parent,kind\n"
        "=cmd|x,a,,\n"  # 1: not an identifier
        "A,a,,\n"
        "A,b,,\n"  # 3: twice
        "B,b,Z,\n"  # 4: no such parent
        "C,c,D,\n"  # 5 and 6: above each other
        "D,d,C,\n"
        "E,e,,law\n"  # 7: unknown kind
        f"{'F' * 41},f,,\n"  # 8: too long
        "H,h\x00idden,,\n"  # 9
        "I,right\u202eleft,,\n"  # 10
    )
    assert errors(rows_bad) == [
        (1, "control_id"),
        (7, "kind"),
        (8, "too_long"),
        (9, "hidden_characters"),
        (10, "hidden_characters"),
        (3, "duplicate"),
        (4, "unknown_parent"),
        (5, "parent_loop"),
        (6, "parent_loop"),
    ]
    assert errors("control_id,kind\nA,heading\n") == [(0, "only_headings")]
    assert len(errors(head + "=,x\n" * 500)) == importing.MAX_ERRORS


def test_cells_are_safe_for_spreadsheets_and_come_back_unchanged() -> None:
    for evil in ("=1+1", "+1", "-1", "@SUM(A1)", "\tx", "=HYPERLINK(1)"):
        safe = importing.safe_cell(evil)
        assert safe == f"'{evil}" and importing._plain(safe) == evil
    assert importing.safe_cell("Access") == "Access" and importing._plain("'quoted'") == "'quoted'"


# --------------------------------------------------------------------------- own lists


def test_who_may_manage_offer_and_read() -> None:
    p = Permission
    assert [r for r in Role if has_permission(r, p.CONTROL_LIST_MANAGE)] == [
        Role.ORG_ADMIN,
        Role.CLIENT_ADMIN,
    ]
    assert Role.CLIENT_USER not in [r for r in Role if has_permission(r, p.CONTROL_LIST_OFFER)]
    readers = {r for r in Role if has_permission(r, p.CLIENT_COMPLIANCE_READ)}
    assert readers == {Role.ORG_ADMIN, Role.CLIENT_ADMIN, Role.CLIENT_USER, Role.VIEWER}


def test_a_firms_own_list_from_file_to_audit(
    rep: Rep,  # noqa: F811
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    e, firm = rep.e, rep.e.provider.id
    admin = privileged(e.provider, Role.ORG_ADMIN)
    # A preview stores nothing; neither does a file with an error.
    seen = ok(send_file(admin, firm, dry_run=True), 200)
    assert (seen["imported"], seen["controls"], seen["headings"]) == (False, 3, 1)
    assert seen["sample"][1]["title"] == {"ro": "Cadru de risc TIC", "en": "ICT risk framework"}
    bad = ok(send_file(admin, firm, CSV + "G.1,again,,,,\n"), 200)
    assert bad["imported"] is False and bad["errors"] == [
        {"row": 5, "code": "duplicate", "detail": "G.1"}
    ]
    assert db.scalar(select(func.count()).select_from(ComplianceCatalog)) == 0
    # Only an administrator; another organisation's address answers 404.
    assert send_file(e.lead, firm).status_code == 403
    assert send_file(e.client_admin, firm).status_code == 404
    assert send_file(admin, e.client.id).status_code == 404
    assert send_file(admin, firm, framework="../x").status_code == 422
    assert send_file(admin, firm, content_class="OFFICIAL").status_code == 422
    r = send_file(admin, firm, content_class="LICENSED")
    assert r.status_code == 422 and code(r) == "compliance.licence_attestation_required"

    done = ok(send_file(admin, firm), 200)
    assert done["imported"] and done["created"]
    assert ok(send_file(admin, firm), 200)["created"] is False  # the same file again
    page = ok(e.lead.get(f"/organizations/{firm}/compliance/lists"), 200)
    assert page["manage"] is False and page["offer"] is False
    (row,) = page["lists"]
    assert (row["status"], row["controls"], row["newest"]) == ("UNVERIFIED", 3, True)
    assert e.client_admin.get(f"/organizations/{firm}/compliance/lists").status_code == 404

    # The file read is what a review by the organisation refers to.
    r = admin.post(
        f"/compliance/catalogs/{row['id']}/review",
        json={"status": "VERIFIED", "note": "Compared with our working document."},
    )
    assert ok(r, 200)["effective_status"] == "VERIFIED"

    # The audit can use it now, and only this firm's audits can.
    aid = rep.audit_id
    listed = {f["key"]: f for f in ok(e.client_admin.get(f"/audits/{aid}/scope/frameworks"), 200)}
    assert listed["dora"]["has_list"] and listed["dora"]["owner"] == "firm"
    assert not listed["pci_dss"]["has_list"] and listed["pci_dss"]["name"] == "PCI DSS"
    e2, theirs = other_firm(rep, db, make_org, privileged)
    assert not {f["key"]: f for f in ok(e2.lead.get(f"/audits/{theirs}/scope/frameworks"), 200)}[
        "dora"
    ]["has_list"]
    r = assess(e2.lead, theirs, "G.1", "NON_COMPLIANT", "dora")
    assert r.status_code == 422 and code(r) == "compliance.unknown_framework"

    # A heading is not a control.
    r = assess(e.lead, aid, "G", "COMPLIANT", "dora")
    assert r.status_code == 422 and code(r) == "compliance.unknown_control"
    a = ok(assess(e.lead, aid, "G.1", "COMPLIANT", "dora"))
    assert (a["catalog_id"], a["catalog_version"]) == (row["id"], "2026.1 r1")

    # A new version does not change the audit that already works with the first one.
    more = ok(send_file(admin, firm, CSV + "G.4,New,,,G,\n"), 200)
    assert (more["changes"]["added"], more["changes"]["removed"]) == (1, 0)
    r = assess(e.lead, aid, "G.4", "NON_COMPLIANT", "dora")
    assert r.status_code == 422 and code(r) == "compliance.unknown_control"
    r = assess(e.lead, aid, "G.1", "NON_COMPLIANT", "dora", list_id=more["catalog_id"])
    assert r.status_code == 409 and code(r) == "compliance.list_fixed"
    f = frameworks(e.lead, aid)["dora"]
    assert f["fixed"] and not f["in_scope"] and (f["assessed"], f["total"]) == (1, 3)
    # A rejected list is not offered to another audit; the running one keeps it.
    for cid in (row["id"], more["catalog_id"]):
        ok(
            admin.post(
                f"/compliance/catalogs/{cid}/review",
                json={"status": "REJECTED", "note": "Replaced by the official text."},
            ),
            200,
        )
    ok(assess(e.lead, aid, "G.2", "NOT_APPLICABLE", "dora"))
    later = next_audit(rep)
    r = assess(e.lead, later, "G.1", "NON_COMPLIANT", "dora")
    assert code(r) == "compliance.unknown_framework"

    # The export is safe to open and can be imported again.
    out = admin.get(f"/organizations/{firm}/compliance/catalogs/{row['id']}/export")
    assert out.status_code == 200 and "attachment" in out.headers["content-disposition"]
    again = importing.parse(out.content, "x.csv")
    assert not again.errors
    assert [c["title"] for c in again.controls][1] == "ICT risk framework"
    assert (
        e.lead.get(f"/organizations/{firm}/compliance/catalogs/{row['id']}/export").status_code
        == 403
    )


def test_a_clients_list_counts_only_where_it_was_offered(
    rep: Rep,  # noqa: F811
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    e, org, aid = rep.e, rep.e.client.id, rep.audit_id
    mine = ok(send_file(e.client_admin, org, framework="acme_policy", name="ACME policy"), 200)[
        "catalog_id"
    ]
    base = f"/organizations/{org}/compliance/catalogs/{mine}/offers"
    # Not offered: the audit does not learn that it exists.
    r = assess(e.lead, aid, "G.1", "NON_COMPLIANT", "acme_policy")
    assert code(r) == "compliance.unknown_framework"
    assert "acme_policy" not in e.lead.get(f"/audits/{aid}/scope/frameworks").text
    r = e.lead.post(f"/audits/{aid}/scope/versions", json={**SCOPE, "frameworks": ["acme_policy"]})
    assert r.status_code == 422 and code(r) == "scope.unknown_framework"
    assert e.lead.get(f"/compliance/catalogs/{mine}").status_code == 404

    assert e.client_user.post(base, json={"audit_id": aid}).status_code == 403
    assert e.lead.post(base, json={"audit_id": aid}).status_code == 404
    elsewhere = make_org(OrganizationKind.CLIENT, name="Another client")
    stranger = privileged(elsewhere, Role.CLIENT_ADMIN)
    assert stranger.post(base, json={"audit_id": aid}).status_code == 404
    r = stranger.post(
        f"/organizations/{elsewhere.id}/compliance/catalogs/{mine}/offers", json={"audit_id": aid}
    )
    assert r.status_code == 404
    page = ok(e.client_admin.post(base, json={"audit_id": aid}))
    assert ok(e.client_admin.post(base, json={"audit_id": aid})) == page  # once
    (offer,) = page["lists"][0]["offers"]
    assert offer["audit"]["id"] == aid and offer["in_use"] is False
    assert "control_list_offered" in kinds(db, e.lead)

    # Offered to this audit, not to the client's other one.
    vid = ok(
        e.lead.post(
            f"/audits/{aid}/scope/versions", json={**SCOPE, "frameworks": ["nis2", "acme_policy"]}
        )
    )["id"]
    ok(e.lead.post(f"/audits/{aid}/scope/versions/{vid}/submit"), 200)
    other = next_audit(rep)
    r = assess(e.lead, other, "G.1", "NON_COMPLIANT", "acme_policy")
    assert code(r) == "compliance.unknown_framework"

    # Withdrawn before use, offered again, used: then it stays.
    away = f"{base}/{offer['id']}/withdraw"
    assert ok(e.client_admin.post(away), 200)["lists"][0]["offers"] == []
    r = e.client_admin.post(away)
    assert r.status_code == 409 and code(r) == "compliance.offer_ended"
    assert "acme_policy" not in e.lead.get(f"/audits/{aid}/scope/frameworks").text
    offer = ok(e.client_admin.post(base, json={"audit_id": aid}))["lists"][0]["offers"][0]
    ok(assess(e.lead, aid, "G.1", "NON_COMPLIANT", "acme_policy"))
    r = e.client_admin.post(f"{base}/{offer['id']}/withdraw")
    assert r.status_code == 409 and code(r) == "compliance.list_in_use"
    assert frameworks(e.lead, aid)["acme_policy"]["current"]["owner"] == "client"
    # The database keeps an offer inside its client, and its history.
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("UPDATE control_list_offers SET audit_id = gen_random_uuid()"))
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("DELETE FROM control_list_offers"))


def test_two_lists_for_one_framework_must_be_chosen(
    rep: Rep,  # noqa: F811
    db: Session,
    privileged: Any,  # noqa: F811
) -> None:
    e, aid = rep.e, rep.audit_id
    admin = privileged(e.provider, Role.ORG_ADMIN)
    one = ok(send_file(admin, e.provider.id), 200)["catalog_id"]
    two = ok(send_file(e.client_admin, e.client.id), 200)["catalog_id"]
    ok(
        e.client_admin.post(
            f"/organizations/{e.client.id}/compliance/catalogs/{two}/offers",
            json={"audit_id": aid},
        )
    )
    r = assess(e.lead, aid, "G.1", "NON_COMPLIANT", "dora")
    assert r.status_code == 422 and code(r) == "compliance.choose_list"
    r = assess(e.lead, aid, "G.1", "NON_COMPLIANT", "dora", list_id=str(uuid.uuid4()))
    assert code(r) == "compliance.unknown_list"
    ok(assess(e.lead, aid, "G.1", "NON_COMPLIANT", "dora", list_id=two))
    r = assess(e.lead, aid, "G.2", "NON_COMPLIANT", "dora", list_id=one)
    assert code(r) == "compliance.list_fixed"
    # Where the platform has a list, it is the default, and an own one can replace it.
    own = ok(send_file(admin, e.provider.id, framework="nis2"), 200)["catalog_id"]
    f = frameworks(e.lead, aid)["nis2"]
    assert [x["owner"] for x in f["lists"]] == ["platform", "firm"] and not f["fixed"]
    ok(assess(e.lead, aid, "G.1", "NON_COMPLIANT", list_id=own))
    assert frameworks(e.lead, aid)["nis2"]["current"]["id"] == own
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("DELETE FROM audit_control_lists"))


# --------------------------------------------------------------------------- R91


def test_a_scope_with_frameworks_nobody_can_assess(
    rep: Rep,  # noqa: F811
    sandbox: None,  # noqa: F811
    ids: list[str],
) -> None:
    """R91: DORA was in the scope and silently missing from the report."""
    e, aid = rep.e, rep.audit_id
    approve_scope(e, aid, frameworks=["dora", "gdpr", "nis2"])
    ok(assess(e.lead, aid, ids[0], "COMPLIANT"))
    told = frameworks(e.lead, aid)
    assert told["dora"]["unassessed"] == "no_list" and told["dora"]["current"] is None
    assert told["gdpr"]["unassessed"] == "not_assessed" and told["nis2"]["unassessed"] is None
    before = ok(e.lead.get(f"/audits/{aid}/compliance/before-completion"), 200)
    assert {b["key"]: b["unassessed"] for b in before} == {
        "dora": "no_list",
        "gdpr": "not_assessed",
        "nis2": None,
    }
    rid = new_report(rep, "compliance")
    vid = generate(rep, rid, language="en")["id"]
    flat = " ".join(pdf_text(draft(rep, rid, vid).content).split())
    assert "Frameworks of the approved scope that were not assessed" in flat
    assert "DORA" in flat and "The audit had no list of controls for this framework." in flat
    assert "No control was assessed." in flat
    # They are named even when the optional parts are left out.
    rid2, vid2 = publish(rep, sections=["identification"], language="ro")
    got = e.client_admin.get(f"{rep.base}/{rid2}/versions/{vid2}/render?format=pdf")
    assert "nu a avut o listă de controale" in " ".join(pdf_text(got.content).split())


# --------------------------------------------------------------------------- sources


def test_every_rule_on_sources(
    rep: Rep,  # noqa: F811
    ids: list[str],
    published: dict[str, Any],  # noqa: F811
    db: Session,
) -> None:
    e, aid = rep.e, rep.audit_id
    a, b, *rest = ids
    # "Compliant" in both forms needs a source; a finding or words alone are not one.
    for to in ("COMPLIANT", "PARTIALLY_COMPLIANT"):
        finding = {"type": "finding", "id": rep.findings["tls.cert_expired"]["id"]}
        r = assess(e.lead, aid, a, to, observations=[], finding_refs=[finding])
        assert r.status_code == 422 and code(r) == "compliance.source_required", to
    for to in ("NON_COMPLIANT", "PARTIALLY_COMPLIANT"):
        for nothing in (None, "   "):
            r = assess(e.lead, aid, a, to, recommendation=nothing)
            assert r.status_code == 422 and code(r) == "compliance.recommendation_required"
    # Nothing was fixed by a refused assessment.
    assert db.scalar(select(func.count()).select_from(AuditControlList)) == 0
    tomorrow = str(today() + timedelta(days=2))
    r = assess(e.lead, aid, a, "COMPLIANT", observations=[{**SEEN, "observed_on": tomorrow}])
    assert code(r) == "compliance.observation_in_future"
    for broken in ({"text": "short"}, {"who": ""}, {"method": "guess"}, {"observed_on": None}):
        r = assess(e.lead, aid, a, "COMPLIANT", observations=[{**SEEN, **broken}])
        assert r.status_code == 422, broken

    # The four kinds, chosen from what the audit has.
    d = ready(e.client_user, e.client.id)
    ok(share_document(e.client_user, d, aid))
    sid = shared(e.lead, aid)[0]["id"]
    q = send(e, aid, published["id"])
    fill(e, aid, q["id"])
    ok(
        e.client_user.post(
            f"/audits/{aid}/questionnaires/{q['id']}/submit",
            json={"version": get(e.client_user, aid, q["id"])["version"]},
        ),
        200,
    )
    mfa = ans(get(e.lead, aid, q["id"]), "mfa_scope")
    choices = ok(e.lead.get(f"/audits/{aid}/compliance/sources"), 200)
    assert choices["evidence"] and choices["documents"] == [] and choices["answers"] == []
    # Not reviewed yet: neither the document nor the answer can be relied on.
    r = assess(e.lead, aid, a, "COMPLIANT", observations=[], document_share_ids=[sid])
    assert r.status_code == 422 and code(r) == "compliance.unusable_source"
    ok(e.lead.post(f"/audits/{aid}/documents/{sid}/reviews", json={"status": "accepted"}))
    review = f"/audits/{aid}/questionnaires/{q['id']}/answers/mfa_scope/review"
    ok(e.lead.post(review, json={"version": mfa["version"], "decision": "ACCEPTED"}), 200)
    choices = ok(e.lead.get(f"/audits/{aid}/compliance/sources"), 200)
    (doc_choice,), (ans_choice,) = choices["documents"], choices["answers"]
    assert doc_choice["id"] == sid and "Access control policy" in doc_choice["label"]
    assert ans_choice["label"] == "QST-001 · mfa_scope" and ans_choice["text"]["ro"]
    ev = choices["evidence"][0]["id"]
    ok(
        assess(
            e.lead,
            aid,
            a,
            "COMPLIANT",
            evidence_refs=[{"type": "evidence", "id": ev}],
            document_share_ids=[sid],
            answer_ids=[ans_choice["id"]],
        )
    )
    one = ok(control(e.lead, aid, a), 200)
    used = one["history"][0]["sources"]
    assert [u["kind"] for u in used] == ["evidence", "document", "answer", "observation"]
    assert all(u["sha256"] for u in used[:3]) and used[3]["text"] == SEEN["text"]
    assert not any(u["problem"] for u in used) and one["history"][0]["no_source"] is False

    # Each source is marked when it stops being good; the conclusion does not move.
    row = db.get(TechnicalEvidence, uuid.UUID(ev))
    assert row is not None
    row.validation = EvidenceValidation.REJECTED
    db.commit()
    detail = get(e.lead, aid, q["id"])
    v = ans(detail, "mfa_scope")["version"]
    r = e.lead.post(
        review,
        json={"version": v, "decision": "CLARIFICATION_NEEDED", "note": "Which systems?"},
    )
    ok(r, 200)
    r = e.client_admin.post(f"/library/shares/{sid}/revoke", json={"note": "Outdated."})
    ok(r, 200)
    now = ok(control(e.lead, aid, a), 200)
    assert [u["problem"] for u in now["history"][0]["sources"]] == [
        "rejected",
        "withdrawn",
        "rejected",
        None,
    ]
    assert now["status"] == "COMPLIANT"
    assert frameworks(e.lead, aid)["nis2"]["source_problems"] == 1
    for key, value in (
        ("evidence_refs", [{"type": "evidence", "id": ev}]),
        ("document_share_ids", [sid]),
        ("answer_ids", [ans_choice["id"]]),
        ("answer_ids", [str(uuid.uuid4())]),
    ):
        r = assess(e.lead, aid, b, "COMPLIANT", **{key: value})
        assert r.status_code == 422 and code(r) == "compliance.unusable_source", key
    # Evidence of another audit is not a source here.
    foreign = evidence(db, rep, next_audit(rep))
    r = assess(e.lead, aid, b, "COMPLIANT", evidence_refs=[{"type": "evidence", "id": foreign}])
    assert r.status_code == 422 and code(r) == "compliance.invalid_reference"

    # The database refuses a conclusion without a source, whoever writes it, and keeps
    # what was written.
    with pytest.raises(DBAPIError, match="source"), db.begin_nested():
        db.execute(
            text(
                "INSERT INTO compliance_assessments (id, audit_id, organization_id,"
                " catalog_version, framework, framework_version, control_id, applicable, status,"
                " justification, evidence_refs, finding_refs, assessed_by_user_id, assessed_at)"
                " SELECT gen_random_uuid(), audit_id, organization_id, catalog_version, framework,"
                " framework_version, control_id, applicable, status, justification, '[]', '[]',"
                " assessed_by_user_id, now() FROM compliance_assessments LIMIT 1"
            )
        )
        db.execute(text("SET CONSTRAINTS ALL IMMEDIATE"))
    for sql in (
        "UPDATE compliance_assessment_sources SET label = 'x'",
        "DELETE FROM compliance_assessment_sources",
    ):
        with pytest.raises(DBAPIError), db.begin_nested():
            db.execute(text(sql))
    assert rest


def test_history_colleagues_and_bulk_not_applicable(
    rep: Rep,  # noqa: F811
    ids: list[str],
    db: Session,
) -> None:
    e, aid = rep.e, rep.audit_id
    a, b, c = ids[:3]
    first = ok(assess(e.lead, aid, a, "COMPLIANT", previous_id=None))
    r = assess(e.lead, aid, a, "NON_COMPLIANT", previous_id=None)
    assert r.status_code == 409 and code(r) == "compliance.changed_meanwhile"
    ok(assess(e.lead, aid, a, "NON_COMPLIANT", previous_id=first["id"]))
    one = ok(control(e.lead, aid, a), 200)
    assert [h["status"] for h in one["history"]] == ["NON_COMPLIANT", "COMPLIANT"]
    assert one["status"] == "NON_COMPLIANT" and one["can_assess"] is True

    url = f"/audits/{aid}/compliance/not-applicable"
    body = {"framework": "nis2", "control_ids": [b, c, b], "justification": "No such service."}
    assert e.client_admin.post(url, json=body).status_code == 404
    r = e.lead.post(url, json={**body, "control_ids": [b, "Z.9"]})
    assert r.status_code == 422 and code(r) == "compliance.unknown_control"  # all or none
    assert e.lead.post(url, json={**body, "justification": "no"}).status_code == 422
    assert [x["control_id"] for x in ok(e.lead.post(url, json=body))] == [b, c]
    f = frameworks(e.lead, aid)["nis2"]
    assert (f["assessed"], f["counts"]["NOT_APPLICABLE"], f["total"]) == (3, 2, len(ids))

    # An assessment made before this sprint: shown as it is, marked, never rewritten.
    db.execute(text("SET CONSTRAINTS ALL IMMEDIATE"))  # every assessment above has a source
    db.execute(text("SET CONSTRAINTS ALL DEFERRED"))
    with owner_role(db):
        db.execute(text("ALTER TABLE compliance_assessments DISABLE TRIGGER USER"))
        db.execute(
            text(
                "INSERT INTO compliance_assessments (id, audit_id, organization_id,"
                " catalog_version, framework, framework_version, control_id, applicable, status,"
                " justification, evidence_refs, finding_refs, assessed_by_user_id, assessed_at)"
                " SELECT gen_random_uuid(), audit_id, organization_id, catalog_version, 'gdpr',"
                " 'x', :c, true, 'COMPLIANT', justification, '[]', '[]', assessed_by_user_id,"
                " now() FROM compliance_assessments LIMIT 1"
            ),
            {
                "c": ok(
                    e.lead.get(f"/audits/{aid}/compliance/framework", params={"framework": "gdpr"}),
                    200,
                )["controls"][0]["id"]
            },
        )
        db.execute(text("ALTER TABLE compliance_assessments ENABLE TRIGGER USER"))
    db.commit()
    g = frameworks(e.lead, aid)["gdpr"]
    assert (g["fixed"], g["no_source"], g["assessed"]) == (True, 1, 1)


def test_the_team_page_is_the_teams(
    rep: Rep,  # noqa: F811
    ids: list[str],
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    aid = rep.audit_id
    e2, _ = other_firm(rep, db, make_org, privileged)
    for s in (rep.e.client_admin, rep.e.client_user, e2.lead):
        for path in ("", "/sources", "/before-completion"):
            assert s.get(f"/audits/{aid}/compliance{path}").status_code == 404, path
        r = s.get(f"/audits/{aid}/compliance/framework", params={"framework": "nis2"})
        assert r.status_code == 404
        assert control(s, aid, ids[0]).status_code == 404
    lead = rep.e.lead
    assert control(lead, aid, "nope").status_code == 404
    assert control(lead, aid, "A", "pci_dss").status_code == 404


# --------------------------------------------------------------------------- the whole cycle


def test_the_client_sees_it_after_completion_and_publication(
    rep: Rep,  # noqa: F811
    cl: Fixes,  # noqa: F811
    sandbox: None,  # noqa: F811
    ids: list[str],
    db: Session,
) -> None:
    e, aid = rep.e, rep.audit_id
    a, b, c = ids[:3]
    ok(assess(e.lead, aid, a, "NON_COMPLIANT"))
    ok(assess(e.lead, aid, b, "PARTIALLY_COMPLIANT"))
    ok(assess(e.lead, aid, c, "COMPLIANT"))
    before = {
        x["key"]: x for x in ok(e.lead.get(f"/audits/{aid}/compliance/before-completion"), 200)
    }["nis2"]
    assert [(g["id"], g["published"]) for g in before["gaps"]] == [(a, False), (b, False)]
    assert len(before["not_assessed"]) == len(ids) - 3
    overview = f"/organizations/{e.client.id}/compliance/overview"

    def followed() -> list[str]:
        return [x["control_id"] for x in cl.all()["entries"] if x["kind"] == "compliance"]

    # Published first: nothing yet, the audit is not completed.
    publish(rep)
    assert followed() == []
    before = ok(e.lead.get(f"/audits/{aid}/compliance/before-completion"), 200)
    assert all(g["published"] for x in before for g in x["gaps"])
    # A conclusion that changed after the publication is not what the client has read.
    ok(assess(e.lead, aid, b, "NON_COMPLIANT"))
    complete(rep)
    assert followed() == [a]
    # Published after the completion: the new conclusion enters with the new report.
    publish(rep)
    assert sorted(followed()) == sorted([a, b])
    page = ok(e.client_admin.get(overview), 200)
    (f,) = page["frameworks"]
    assert f["key"] == "nis2" and len(f["columns"]) == 1 and f["other_versions"] is False
    cells = {x["id"]: x["cells"][0] for x in f["controls"]}
    assert (cells[a]["status"], cells[b]["status"]) == ("NON_COMPLIANT", "NON_COMPLIANT")
    assert cells[c]["status"] == "COMPLIANT" and cells[a]["recommendation"] == FIX
    # What a problem of this kind says; a severity is not invented.
    x = next(x for x in cl.all()["entries"] if x["control_id"] == a)
    assert (x["severity"], x["conclusion"], x["framework"]) == (None, "NON_COMPLIANT", "nis2")
    d = cl.get(x["id"])
    assert d["recommendation"] == FIX and d["occurrences"][0]["conclusion"] == "NON_COMPLIANT"
    assert kinds(db, e.client_admin).count("client_fixes_received") == 2
    html = cl.s.get(f"{cl.base}/record?locale=en").text
    assert "not compliant" in html and a in html
    # The other side, other people: nothing.
    assert e.lead.get(overview).status_code == 404
    assert ok(e.client_user.get(overview), 200) == page
    r = e.client_admin.get(f"/organizations/{e.provider.id}/compliance/overview")
    assert r.status_code == 404
    # The client cannot close it.
    ok(e.client_admin.get(f"{cl.base}/{x['id']}"), 200)
    assert cl.ok(x["id"], "done")["status"] == "DECLARED_FIXED"


def test_from_audit_to_correction_to_the_next_audit(
    rep: Rep,  # noqa: F811
    cl: Fixes,  # noqa: F811
    sandbox: None,  # noqa: F811
    ids: list[str],
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    e, a = rep.e, ids[0]
    old = ok(assess(e.lead, rep.audit_id, a, "NON_COMPLIANT"))
    publish(rep)
    complete(rep)
    entry = cl.of("compliance")
    eid = entry["id"]
    cl.ok(eid, "done", body="Backups are encrypted since May.")

    nxt = second(rep, db)
    assert ok(control(e.lead, nxt.audit_id, a), 200)["shared"] is None  # not shown yet
    ok(share(cl, nxt.audit_id, eid), 200)
    seen = ok(control(e.lead, nxt.audit_id, a), 200)["shared"]
    assert seen["entry_id"] == eid and seen["entry"]["conclusion"] == "NON_COMPLIANT"
    assert seen["entry"]["status"] == "DECLARED_FIXED" and seen["open"] is True

    def check(result: str, assessment: str, **kw: Any) -> Any:
        return e.lead.post(
            f"/audits/{nxt.audit_id}/client-fixes/{eid}/verifications",
            json={"result": result, "note": "Seen again.", "assessment_id": assessment, **kw},
        )

    # The conclusion of the old audit proves nothing in this one.
    r = check("FIXED", old["id"])
    assert r.status_code == 422 and code(r) == "client_fix.unknown_evidence"
    other = ok(assess(e.lead, nxt.audit_id, ids[1], "COMPLIANT"))
    assert code(check("FIXED", other["id"])) == "client_fix.unknown_evidence"
    # Assessing compliant does not close it by itself; the team says so.
    good = ok(assess(e.lead, nxt.audit_id, a, "COMPLIANT"))
    assert cl.get(eid)["status"] == "DECLARED_FIXED"
    r = check("NOT_FIXED", good["id"])
    assert r.status_code == 422 and code(r) == "client_fix.assessment_differs"
    ok(check("FIXED", good["id"]))
    now = cl.get(eid)
    assert now["status"] == "VERIFIED" and now["verifications"][0]["evidence"] == 1
    assert cl.update(eid, "reopen").status_code == 409  # the client closes and opens nothing

    # The report of this audit says what became of it; the technical one stays technical.
    rid = new_report(nxt, "compliance")
    vid = generate(nxt, rid, language="en")["id"]
    snap = ok(e.lead.get(f"{nxt.base}/{rid}/versions/{vid}/snapshot"), 200)
    (was,) = snap["earlier_noncompliances"]
    assert (was["result"], was["conclusion"]) == ("FIXED", "NON_COMPLIANT")
    assert snap["earlier_problems"] == []
    flat = " ".join(pdf_text(draft(nxt, rid, vid).content).split())
    assert "Non-compliances from earlier audits" in flat and entry["label"] in flat
    publish(nxt)
    complete(nxt)
    page = ok(e.client_admin.get(f"/organizations/{e.client.id}/compliance/overview"), 200)
    (f,) = page["frameworks"]
    cells = next(c for c in f["controls"] if c["id"] == a)["cells"]
    assert [x["status"] for x in cells] == ["NON_COMPLIANT", "COMPLIANT"]

    # Not compliant again in a third audit: the same entry, open again.
    third = second(rep, db)
    ok(assess(e.lead, third.audit_id, a, "PARTIALLY_COMPLIANT"))
    publish(third)
    complete(third)
    again = cl.of("compliance")
    assert again["id"] == eid and again["status"] == "OPEN"
    assert [o["conclusion"] for o in again["occurrences"]] == [
        "NON_COMPLIANT",
        "PARTIALLY_COMPLIANT",
    ]
    # Another firm sees it only if the client shows it, and never the first firm's name.
    e2, theirs = other_firm(rep, db, make_org, privileged)
    ok(share(cl, theirs, eid), 200)
    (t,) = ok(e2.lead.get(f"/audits/{theirs}/client-fixes"), 200)
    assert t["entry"]["control_id"] == a and all(
        x["audit_reference"] is None for x in t["entry"]["found"]
    )
    row = db.scalars(select(ClientFixVerification)).one()
    assert str(row.assessment_id) == good["id"]


def test_reports_published_before_this_sprint(
    rep: Rep,  # noqa: F811
    cl: Fixes,  # noqa: F811
    sandbox: None,  # noqa: F811
    ids: list[str],
    db: Session,
) -> None:
    """Their snapshot has no identifiers of assessments and no owner of a list: the
    conclusion is recognised by its time. The client brings them in from its list."""
    ok(assess(rep.e.lead, rep.audit_id, ids[0], "NON_COMPLIANT"))
    _, vid = publish(rep)
    with owner_role(db):
        snap = json.loads(
            db.scalar(text("SELECT snapshot FROM report_versions WHERE id = :v"), {"v": vid})
        )
        del snap["compliance"]["unassessed"], snap["earlier_noncompliances"]
        for fw in snap["compliance"]["frameworks"]:
            for k in ("list_owner", "list_version", "licence", "reviewed"):
                del fw[k]
            for c in fw["controls"]:
                del c["assessment_id"], c["sources"]
        body = json.dumps(snap)
        db.execute(text("SET CONSTRAINTS ALL IMMEDIATE"))
        db.execute(text("ALTER TABLE report_versions DISABLE TRIGGER USER"))
        db.execute(
            text(
                "UPDATE report_versions SET snapshot = :s, snapshot_sha256 = :h,"
                " template_version = 4 WHERE id = :v"
            ),
            {"s": body, "h": hashlib.sha256(body.encode()).hexdigest(), "v": vid},
        )
        a = db.get(Audit, uuid.UUID(rep.audit_id))
        assert a is not None
        a.status = AuditStatus.COMPLETED  # completed without an intake
        db.flush()
        db.execute(text("ALTER TABLE report_versions ENABLE TRIGGER USER"))
    db.commit()
    (left,) = cl.all()["importable"]
    assert left["audit"]["id"] == rep.audit_id
    ok(cl.post("/import", audit_id=rep.audit_id), 200)
    assert cl.of("compliance")["control_id"] == ids[0]
    page = ok(cl.s.get(f"/organizations/{rep.e.client.id}/compliance/overview"), 200)
    assert page["frameworks"][0]["key"] == "nis2"
    # The old template still renders the old snapshot.
    ctx = _ctx(snap)
    t = rtpl.TEMPLATES[("compliance", 4)]
    old = render_html(rtpl.build(t, ctx, rtpl.resolve_sections(t, None))).decode()
    assert ids[0] in old and "What the conclusions rest on" not in old


def _ctx(data: dict[str, Any], lang: str = "en") -> rtpl.Context:
    from tests.test_reports import _ctx as base

    return base(data, lang, True)  # type: ignore[no-any-return]


def test_a_hostile_list_stays_text_everywhere(
    rep: Rep,  # noqa: F811
    privileged: Any,  # noqa: F811
    db: Session,
) -> None:
    evil = "<script>alert(1)</script>"
    admin = privileged(rep.e.provider, Role.ORG_ADMIN)
    data = json.dumps([{"control_id": "X.1", "title": evil, "description": "=1+1"}])
    got = ok(
        # Not declared complete, and nothing said about what is missing: still a report.
        send_file(
            admin,
            rep.e.provider.id,
            data,
            "x.json",
            name=evil,
            source="javascript:x()",
            complete=False,
        ),
        200,
    )
    ok(assess(rep.e.lead, rep.audit_id, "X.1", "COMPLIANT", "dora"))
    rid = new_report(rep, "compliance")
    vid = generate(rep, rid)["id"]
    snap = ok(rep.e.lead.get(f"{rep.base}/{rid}/versions/{vid}/snapshot"), 200)
    t = rtpl.TEMPLATES[("compliance", 5)]
    for lang in ("ro", "en"):
        html = render_html(rtpl.build(t, _ctx(snap, lang), rtpl.resolve_sections(t, None))).decode()
        assert evil not in html and "&lt;script&gt;" in html
        assert 'href="javascript' not in html
        assert ("nu a fost declarată completă" if lang == "ro" else "not declared complete") in html
    out = admin.get(
        f"/organizations/{rep.e.provider.id}/compliance/catalogs/{got['catalog_id']}/export"
    )
    assert "'=1+1" in out.content.decode("utf-8-sig")


def test_related_controls_are_information(
    rep: Rep,  # noqa: F811
    cl: Fixes,  # noqa: F811
    sandbox: None,  # noqa: F811
    privileged: Any,  # noqa: F811
    db: Session,
) -> None:
    """A correspondence between frameworks is shown; it merges and closes nothing."""
    e = rep.e
    admin = privileged(e.provider, Role.ORG_ADMIN)
    one = ok(send_file(admin, e.provider.id), 200)["catalog_id"]
    two = ok(send_file(admin, e.provider.id, framework="soc2", name="SOC 2 notes"), 200)[
        "catalog_id"
    ]
    ok(
        admin.post(
            "/compliance/mappings",
            json={
                "organization_id": str(e.provider.id),
                "from_catalog_id": one,
                "from_control_id": "G.1",
                "to_catalog_id": two,
                "to_control_id": "G.2",
                "relation": "SUBSET",
                "rationale": "Both ask for a register.",
            },
        )
    )
    (x,) = ok(control(e.lead, rep.audit_id, "G.2", "soc2"), 200)["related"]
    assert (x["framework"], x["control_id"], x["relation"]) == (
        "DORA checklist",
        "G.1",
        "SUPERSET",
    )
    ok(assess(e.lead, rep.audit_id, "G.1", "NON_COMPLIANT", "dora"))
    ok(assess(e.lead, rep.audit_id, "G.2", "NON_COMPLIANT", "soc2"))
    publish(rep)
    complete(rep)
    rows = [r for r in cl.all()["entries"] if r["kind"] == "compliance"]
    assert {(r["framework"], r["control_id"]) for r in rows} == {("dora", "G.1"), ("soc2", "G.2")}


def test_an_own_list_says_which_framework_it_is_about() -> None:
    assert lists._named("dora", "Checklist 2026") == "DORA — Checklist 2026"
    assert lists._named("dora", "Our dora checklist") == "Our dora checklist"
    assert lists._named("soc2", "Checklist") == "SOC 2 — Checklist"
    assert lists._named("iso_27001", "Annex A") == "ISO/IEC 27001 — Annex A"
    assert lists._named("internal_policy", "Internal policy") == "Internal policy"


def test_identity_of_a_requirement() -> None:
    a, b = uuid.uuid4(), uuid.uuid4()
    assert requirement_key("dora", "G.1", a) == requirement_key("dora", "G.1", b)
    assert requirement_key("own", "G.1", a) != requirement_key("own", "G.1", b)
    assert requirement_key("dora", "G.1", a) != requirement_key("soc2", "G.1", a)


def test_counts_in_the_database(rep: Rep, ids: list[str], db: Session) -> None:  # noqa: F811
    ok(assess(rep.e.lead, rep.audit_id, ids[0], "COMPLIANT"))
    ok(assess(rep.e.lead, rep.audit_id, ids[0], "PARTIALLY_COMPLIANT"))
    assert db.scalar(select(func.count()).select_from(ComplianceAssessment)) == 2
    assert db.scalar(select(func.count()).select_from(ComplianceAssessmentSource)) == 2
    assert db.scalar(select(func.count()).select_from(AuditControlList)) == 1
