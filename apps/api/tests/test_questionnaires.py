"""Sprint 08 — questionnaires: templates, condition grammar, client completion, auditor
review, compliance linkage, report section, isolation and history.

Synthetic data only. Everything goes through the HTTP API except the pure grammar
checks, the report rendering, the maintenance job and the database-level checks.
"""

from __future__ import annotations

import copy
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.questionnaires import (
    MAX_CONDITION_DEPTH,
    AnswerError,
    DefinitionError,
    evaluate,
    normalize_answer,
    validate_definition,
    visibility,
)
from app.core.rbac import OrganizationKind, Role
from app.models import (
    Audit,
    ComplianceAssessment,
    DocumentRequest,
    Notification,
    QuestionnaireTemplateVersion,
)
from app.services.operations import maintenance
from app.services.questionnaires import templates as tpl
from tests.conftest import API, LoggedIn
from tests.test_audits import Engagement, create_audit, eng, privileged  # noqa: F401
from tests.test_documents_av import INFECTED_PDF, PDF

today = date.today  # at the time of use: a run may cross midnight


def code(r: Any) -> str:
    return str(r.json()["error"]["code"])


def q(key: str, qtype: str = "yes_no_na", **kw: Any) -> dict[str, Any]:
    return {"key": key, "type": qtype, "text": {"ro": f"Întrebare {key}", "en": f"Q {key}"}, **kw}


def definition(*questions: dict[str, Any]) -> dict[str, Any]:
    return {
        "title": {"ro": "Test", "en": "Test"},
        "sections": [
            {"key": "s1", "title": {"ro": "S1", "en": "S1"}, "questions": list(questions)}
        ],
    }


def bad(defn: dict[str, Any]) -> str:
    with pytest.raises(DefinitionError) as e:
        validate_definition(defn, tpl.known_controls())
    return e.value.code


OPTS = [
    {"key": "a", "label": {"ro": "A", "en": "A"}},
    {"key": "b", "label": {"ro": "B", "en": "B"}},
    {"key": "c", "label": {"ro": "C", "en": "C"}},
]


# --------------------------------------------------------------------------- grammar


def test_starter_template_is_valid_and_reproduces_no_standard_text() -> None:
    questions = validate_definition(tpl.starter_definition(), tpl.known_controls())
    assert len(questions) == 12
    controls = {(c["framework"], c["control_id"]) for x in questions for c in x.get("controls", [])}
    assert ("iso_27001", "A.5.15") in controls and ("nis2", "Art. 21(2)(j)") in controls
    # Control references are identifiers only: no "title"/"text" copied from a standard.
    for x in questions:
        for c in x.get("controls", []):
            assert set(c) == {"framework", "control_id"}


def test_definition_validation_refuses_malformed_templates() -> None:
    assert bad({"title": {"ro": "x"}, "sections": []}) == "questionnaire.invalid_text"
    assert bad(definition()) == "questionnaire.empty_section"
    assert bad(definition(q("a"), q("a"))) == "questionnaire.invalid_key"
    assert bad(definition(q("Bad-Key"))) == "questionnaire.invalid_key"
    assert bad(definition(q("a", "script"))) == "questionnaire.invalid_type"
    assert bad(definition(q("a", "single_choice"))) == "questionnaire.invalid_options"
    assert bad(definition(q("a", "single_choice", options=OPTS[:1]))) == (
        "questionnaire.invalid_options"
    )
    assert bad(definition(q("a", options=OPTS))) == "questionnaire.invalid_options"
    assert bad(definition(q("a", "number", min=5, max=1))) == "questionnaire.invalid_bounds"
    assert bad(definition(q("a", min=1))) == "questionnaire.invalid_bounds"
    unknown = [{"framework": "iso_27001", "control_id": "A.99.1"}]
    assert bad(definition(q("a", controls=unknown))) == "questionnaire.unknown_control"
    assert bad(definition({**q("a"), "eval": "x"})) == "questionnaire.invalid_question"
    assert bad({**definition(q("a")), "script": "x"}) == "questionnaire.invalid_definition"


def test_condition_grammar_refuses_cycles_forward_refs_and_bad_operators() -> None:
    cond_self = {"q": "a", "op": "eq", "value": "yes"}
    assert bad(definition(q("a", condition=cond_self))) == "questionnaire.condition_reference"
    forward = {"q": "b", "op": "eq", "value": "yes"}
    assert bad(definition(q("a", condition=forward), q("b"))) == (
        "questionnaire.condition_reference"
    )
    # Operator must suit the referenced type; value must be valid for it.
    for cond in (
        {"q": "a", "op": "gt", "value": 1},
        {"q": "a", "op": "eq", "value": "maybe"},
        {"q": "a", "op": "in", "value": []},
        {"q": "a", "op": "answered", "value": "yes"},
        {"q": "a", "op": "exec", "value": "yes"},
        {"q": "a", "op": "eq"},
        {"all": []},
        {"all": [cond_self], "any": [cond_self]},
        "a == 'yes'",
    ):
        assert bad(definition(q("a"), q("b", condition=cond))) == "questionnaire.invalid_condition"
    # Depth and size limits.
    deep: dict[str, Any] = cond_self
    for _ in range(MAX_CONDITION_DEPTH):
        deep = {"not": deep}
    assert bad(definition(q("a"), q("b", condition=deep))) == (
        "questionnaire.condition_too_complex"
    )
    wide = {"any": [{"all": [cond_self] * 10}] * 3}
    assert bad(definition(q("a"), q("b", condition=wide))) == (
        "questionnaire.condition_too_complex"
    )
    # Valid: every operator on a suitable type.
    ok = definition(
        q("yn"),
        q("one", "single_choice", options=OPTS),
        q("many", "multi_choice", options=OPTS),
        q("num", "number"),
        q("txt", "short_text"),
        q(
            "z",
            "long_text",
            condition={
                "all": [
                    {"q": "yn", "op": "in", "value": ["yes", "na"]},
                    {"q": "one", "op": "not_in", "value": ["c"]},
                    {"q": "many", "op": "includes", "value": "b"},
                    {"q": "num", "op": "gte", "value": 3},
                    {"not": {"q": "txt", "op": "eq", "value": "skip"}},
                ]
            },
        ),
    )
    assert len(validate_definition(ok, tpl.known_controls())) == 6


def test_condition_evaluation_cases_shared_with_the_web_client() -> None:
    """The same cases are checked by the TypeScript evaluator (questionnaire.test.ts)."""
    eq_yes = {"q": "a", "op": "eq", "value": "yes"}
    cases: list[tuple[dict[str, Any], dict[str, Any], bool]] = [
        (eq_yes, {"a": "yes"}, True),
        (eq_yes, {"a": "no"}, False),
        (eq_yes, {}, False),  # missing: every comparison is false...
        ({"q": "a", "op": "neq", "value": "yes"}, {}, False),
        ({"q": "a", "op": "answered", "value": False}, {}, True),  # ...except answered:false
        ({"q": "a", "op": "answered", "value": True}, {"a": "no"}, True),
        ({"not": eq_yes}, {}, True),
        ({"q": "n", "op": "gt", "value": 3}, {"n": 4}, True),
        ({"q": "n", "op": "lte", "value": 3}, {"n": 4}, False),
        ({"q": "m", "op": "includes", "value": "b"}, {"m": ["a", "b"]}, True),
        ({"q": "m", "op": "includes", "value": "c"}, {"m": ["a", "b"]}, False),
        ({"any": [eq_yes, {"q": "n", "op": "lt", "value": 0}]}, {"n": -1}, True),
        ({"all": [eq_yes, {"q": "n", "op": "lt", "value": 0}]}, {"a": "yes", "n": 1}, False),
    ]
    for cond, values, expected in cases:
        answered = {k: True for k in values}
        assert evaluate(cond, values, answered) is expected, (cond, values)
    # Visibility chains: a hidden question does not count as answered downstream.
    qs = [
        q("a"),
        q("b", condition={"q": "a", "op": "eq", "value": "yes"}),
        q("c", condition={"q": "b", "op": "answered", "value": True}),
    ]
    assert visibility(qs, {"a": "yes", "b": "no"}) == {"a": True, "b": True, "c": True}
    assert visibility(qs, {"a": "no", "b": "no"}) == {"a": True, "b": False, "c": False}


def test_answer_normalisation_per_type() -> None:
    assert normalize_answer(q("a"), "na") == "na"
    assert normalize_answer(q("m", "multi_choice", options=OPTS), ["c", "a"]) == ["a", "c"]
    assert normalize_answer(q("t", "short_text"), "  hi  ") == "hi"
    assert normalize_answer(q("t", "short_text"), "   ") is None
    assert normalize_answer(q("d", "date"), "2026-01-31") == "2026-01-31"
    assert normalize_answer(q("n", "number", min=0, max=10), 10) == 10
    for question, value in (
        (q("a"), "maybe"),
        (q("a"), True),
        (q("m", "multi_choice", options=OPTS), ["a", "a"]),
        (q("m", "multi_choice", options=OPTS), []),
        (q("s", "single_choice", options=OPTS), "z"),
        (q("t", "short_text"), "x" * 501),
        (q("t", "short_text"), "a\x00b"),
        (q("n", "number"), "5"),
        (q("n", "number"), float("nan")),
        (q("n", "number", min=0, max=10), 11),
        (q("d", "date"), "31/01/2026"),
        (q("f", "file"), "x"),
    ):
        with pytest.raises(AnswerError):
            normalize_answer(question, value)


# --------------------------------------------------------------------------- templates


def new_template(s: LoggedIn, org_id: Any, **body: Any) -> dict[str, Any]:
    r = s.post(
        f"/organizations/{org_id}/questionnaire-templates",
        json={"name": "Baseline controls", "from_starter": True, **body},
    )
    assert r.status_code == 201, r.text
    return dict(r.json())


def draft_of(s: LoggedIn, t: dict[str, Any]) -> dict[str, Any]:
    v = next(v for v in t["versions"] if v["status"] == "DRAFT")
    return dict(s.get(f"/questionnaire-templates/{t['id']}/versions/{v['id']}").json())


def publish(s: LoggedIn, t: dict[str, Any]) -> dict[str, Any]:
    v = draft_of(s, t)
    r = s.post(
        f"/questionnaire-templates/{t['id']}/versions/{v['id']}/publish",
        json={"revision": v["revision"]},
    )
    assert r.status_code == 200, r.text
    return dict(r.json())


def test_template_versioning_publication_freeze_and_access(
    eng: Engagement,  # noqa: F811
    db: Session,
    make_org: Any,
    privileged: Any,  # noqa: F811
) -> None:
    t = new_template(eng.lead, eng.provider.id)
    v = draft_of(eng.lead, t)
    assert v["status"] == "DRAFT" and v["definition_sha256"] is None and v["revision"] == 1
    base = f"/questionnaire-templates/{t['id']}/versions/{v['id']}"
    # Saving validates; a stale revision is refused.
    broken = copy.deepcopy(v["definition"])
    broken["sections"][0]["questions"][1]["condition"] = {"q": "nope", "op": "eq", "value": "x"}
    r = eng.lead.put(base, json={"revision": 1, "definition": broken})
    assert r.status_code == 422 and code(r) == "questionnaire.condition_reference"
    edited = copy.deepcopy(v["definition"])
    edited["sections"][0]["title"]["en"] = "Access control (edited)"
    r = eng.lead.put(base, json={"revision": 1, "definition": edited})
    assert r.status_code == 200 and r.json()["revision"] == 2
    r = eng.lead.put(base, json={"revision": 1, "definition": edited})
    assert r.status_code == 409 and code(r) == "operations.stale_version"
    # Publish: hash, links, frozen.
    pub = publish(eng.lead, eng.lead.get(f"/questionnaire-templates/{t['id']}").json())
    assert pub["status"] == "PUBLISHED" and len(pub["definition_sha256"]) == 64
    assert pub["definition_sha256"] == tpl.definition_hash(edited)
    r = eng.lead.put(base, json={"revision": 2, "definition": edited})
    assert r.status_code == 409 and code(r) == "questionnaire.version_frozen"
    links = db.execute(
        text("SELECT count(*) FROM questionnaire_control_links WHERE version_id = :v"),
        {"v": v["id"]},
    ).scalar()
    assert links == 16
    # The database refuses to change a published definition, even outside the API.
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(
            text("UPDATE questionnaire_template_versions SET definition = '{}' WHERE id = :v"),
            {"v": v["id"]},
        )
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(
            text("DELETE FROM questionnaire_template_versions WHERE id = :v"), {"v": v["id"]}
        )
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("UPDATE questionnaire_control_links SET control_id = 'x'"))
    # New draft = copy; one draft at a time.
    r = eng.lead.post(f"/questionnaire-templates/{t['id']}/versions")
    assert r.status_code == 201 and r.json()["number"] == 2
    assert r.json()["definition"] == pub["definition"]
    r = eng.lead.post(f"/questionnaire-templates/{t['id']}/versions")
    assert r.status_code == 409 and code(r) == "questionnaire.draft_exists"
    # Retire.
    r = eng.lead.post(f"{base}/retire")
    assert r.status_code == 200 and r.json()["status"] == "RETIRED"
    actions = [
        h["action"] for h in eng.lead.get(f"/questionnaire-templates/{t['id']}/history").json()
    ]
    assert actions == ["create", "save", "publish", "new_version", "retire"]
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("UPDATE questionnaire_template_events SET note = 'x'"))
    # Access: authoring is org_admin / lead_auditor of the provider; others see nothing.
    assert eng.auditor.get("/questionnaire-templates").json() == []
    assert eng.auditor.get(f"/questionnaire-templates/{t['id']}").status_code == 404
    r = eng.auditor.post(
        f"/organizations/{eng.provider.id}/questionnaire-templates", json={"name": "Mine"}
    )
    assert r.status_code == 403
    for s in (eng.client_admin, eng.client_user):
        assert s.get(f"/questionnaire-templates/{t['id']}").status_code == 404
        r = s.post(f"/organizations/{eng.client.id}/questionnaire-templates", json={"name": "Mine"})
        assert r.status_code == 403
    other = privileged(make_org(OrganizationKind.PROVIDER, name="Other firm"), Role.LEAD_AUDITOR)
    assert other.get(f"/questionnaire-templates/{t['id']}").status_code == 404
    r = other.post(
        f"/organizations/{eng.provider.id}/questionnaire-templates", json={"name": "Foreign"}
    )
    assert r.status_code == 404
    admin = privileged(eng.provider, Role.ORG_ADMIN)
    assert [x["id"] for x in admin.get("/questionnaire-templates").json()] == [t["id"]]


# --------------------------------------------------------------------------- engagement


@pytest.fixture
def audit(eng: Engagement) -> str:  # noqa: F811
    return str(create_audit(eng)["id"])


@pytest.fixture
def published(eng: Engagement) -> dict[str, Any]:  # noqa: F811
    t = new_template(eng.lead, eng.provider.id)
    return publish(eng.lead, t)


def send(e: Engagement, aid: str, version_id: str, **kw: Any) -> dict[str, Any]:
    body = {
        "template_version_id": version_id,
        "due_date": str(today() + timedelta(days=14)),
        "send": True,
        **kw,
    }
    r = e.lead.post(f"/audits/{aid}/questionnaires", json=body)
    assert r.status_code == 201, r.text
    return dict(r.json())


def answer(s: LoggedIn, aid: str, qid: str, key: str, value: Any, version: int | None = None):  # type: ignore[no-untyped-def]
    return s.put(
        f"/audits/{aid}/questionnaires/{qid}/answers/{key}",
        json={"value": value, "version": version},
    )


def ans(detail: dict[str, Any], key: str) -> dict[str, Any]:
    return next(a for a in detail["answers"] if a["question_key"] == key)


def upload(s: LoggedIn, aid: str, qid: str, key: str, data: bytes = PDF, name: str = "p.pdf"):  # type: ignore[no-untyped-def]
    return s.post(
        f"/audits/{aid}/questionnaires/{qid}/answers/{key}/files",
        files={"file": (name, data, "application/pdf")},
    )


def get(s: LoggedIn, aid: str, qid: str) -> dict[str, Any]:
    r = s.get(f"/audits/{aid}/questionnaires/{qid}")
    assert r.status_code == 200, r.text
    return dict(r.json())


def fill(e: Engagement, aid: str, qid: str) -> None:
    """A complete, valid set of answers to the starter template."""
    for key, value in (
        ("access_policy", "yes"),
        ("access_review_frequency", "quarterly"),
        ("mfa_scope", ["admin", "remote"]),
        ("backup_exists", "no"),
        ("incident_plan", "yes"),
        ("incident_contact", "CISO"),
    ):
        r = answer(e.client_user, aid, qid, key, value)
        assert r.status_code == 200, (key, r.text)
    assert upload(e.client_user, aid, qid, "access_policy_doc").status_code == 201


def test_full_cycle_client_answers_auditor_reviews_nothing_decided_automatically(
    eng: Engagement,  # noqa: F811
    audit: str,
    published: dict[str, Any],
    db: Session,
) -> None:
    qn = send(eng, audit, published["id"], instructions="Please answer before the kick-off.")
    qid = qn["id"]
    assert qn["label"] == "QST-001" and qn["status"] == "SENT"
    assert db.scalar(
        select(Notification).where(
            Notification.user_id == eng.client_user.user.id,
            Notification.kind == "questionnaire_sent",
        )
    )
    # Sides cannot swap.
    assert answer(eng.lead, audit, qid, "access_policy", "yes").status_code == 403
    r = eng.client_admin.post(f"/audits/{audit}/questionnaires/{qid}/complete", json={"version": 2})
    assert r.status_code == 403
    # Hidden question: refused.
    r = answer(eng.client_user, audit, qid, "access_policy_doc", None)
    assert r.status_code == 422 and code(r) == "questionnaire.question_hidden"
    r = upload(eng.client_user, audit, qid, "access_policy_doc")
    assert r.status_code == 422 and code(r) == "questionnaire.question_hidden"
    # Type validation on the server.
    r = answer(eng.client_user, audit, qid, "access_policy", "maybe")
    assert r.status_code == 422 and code(r) == "questionnaire.invalid_answer"
    r = answer(eng.client_user, audit, qid, "privileged_accounts", -1)
    assert r.status_code == 422 and code(r) == "questionnaire.out_of_range"
    r = answer(eng.client_user, audit, qid, "nope", "yes")
    assert r.status_code == 422 and code(r) == "questionnaire.unknown_question"
    # First answer moves the questionnaire IN_PROGRESS; optimistic versions.
    r = answer(eng.client_user, audit, qid, "mfa_scope", ["remote"])
    assert r.status_code == 200 and r.json()["questionnaire_status"] == "IN_PROGRESS"
    assert r.json()["answer"]["value"] == ["remote"] and r.json()["answer"]["version"] == 1
    xss = "<script>alert(1)</script> no MFA on the legacy ERP"
    r = answer(eng.client_admin, audit, qid, "mfa_exceptions", xss)
    assert r.status_code == 200 and r.json()["answer"]["value"] == xss  # stored verbatim
    r = answer(eng.client_admin, audit, qid, "mfa_scope", ["remote", "email"], version=0)
    assert r.status_code == 409 and code(r) == "operations.stale_version"
    # An answer that hides a later question clears it (recorded).
    r = answer(eng.client_user, audit, qid, "mfa_scope", ["admin", "remote"], version=1)
    assert r.status_code == 200 and r.json()["cleared"] == ["mfa_exceptions"]
    assert r.json()["answer"]["value"] == ["remote", "admin"]  # canonical option order
    # Submitting with required questions missing: refused, naming them.
    r = eng.client_user.post(
        f"/audits/{audit}/questionnaires/{qid}/submit",
        json={"version": get(eng.client_user, audit, qid)["version"]},
    )
    assert r.status_code == 422 and code(r) == "questionnaire.incomplete"
    assert "access_policy" in r.json()["error"]["message"]
    fill(eng, audit, qid)
    # An infected upload is stored but never counts as evidence.
    r = upload(eng.client_user, audit, qid, "access_policy_doc", INFECTED_PDF, "bad.pdf")
    assert r.status_code == 201
    files = r.json()["answer"]["files"]
    assert [f["filename"] for f in files] == ["p.pdf"]
    detail = get(eng.client_user, audit, qid)
    assert detail["missing_required"] == [] and (detail["answered"], detail["questions"]) == (7, 9)
    assert ans(detail, "backup_last_restore_test")["visible"] is False
    r = eng.client_user.post(
        f"/audits/{audit}/questionnaires/{qid}/submit", json={"version": detail["version"]}
    )
    assert r.status_code == 200 and r.json()["status"] == "SUBMITTED"
    assert db.scalar(
        select(Notification).where(
            Notification.user_id == eng.lead.user.id,
            Notification.kind == "questionnaire_submitted",
        )
    )
    # Read-only for the client once submitted.
    r = answer(eng.client_user, audit, qid, "incident_notes", "late")
    assert r.status_code == 409 and code(r) == "questionnaire.not_editable"
    # Review: notes required for anything but acceptance; FILE acceptance needs CLEAN.
    detail = get(eng.lead, audit, qid)
    assert detail["to_review"] == 7
    base = f"/audits/{audit}/questionnaires/{qid}/answers"

    def review(key: str, decision: str, **kw: Any) -> Any:
        a = ans(get(eng.lead, audit, qid), key)
        return eng.lead.post(
            f"{base}/{key}/review", json={"version": a["version"], "decision": decision, **kw}
        )

    r = review("access_policy", "NOT_VERIFIABLE")
    assert r.status_code == 422 and code(r) == "questionnaire.note_required"
    assert review("access_policy", "ACCEPTED").json()["status"] == "UNDER_REVIEW"
    assert review("access_policy_doc", "ACCEPTED").status_code == 200
    r = review(
        "incident_contact",
        "CLARIFICATION_NEEDED",
        note="Name the deputy as well.",
        open_request=True,
    )
    assert r.status_code == 200
    req_id = ans(r.json(), "incident_contact")["request_id"]
    req = db.get(DocumentRequest, req_id)
    assert req is not None and req.kind == "clarification" and req.title.startswith("QST-001 · ")
    r = eng.lead.post(
        f"{base}/backup_last_restore_test/review", json={"version": 1, "decision": "ACCEPTED"}
    )
    assert r.status_code == 422 and code(r) == "questionnaire.not_answered"  # hidden
    # Completion needs every answer reviewed and no clarification pending.
    v = get(eng.lead, audit, qid)["version"]
    r = eng.lead.post(f"/audits/{audit}/questionnaires/{qid}/complete", json={"version": v})
    assert r.status_code == 409 and code(r) == "questionnaire.review_incomplete"
    # The client does not see the reviews while under review.
    client_view = get(eng.client_user, audit, qid)
    assert all(a["review_status"] is None for a in client_view["answers"])
    assert client_view["to_review"] == 0
    # Return for more information.
    r = eng.lead.post(
        f"/audits/{audit}/questionnaires/{qid}/return",
        json={"version": v, "note": "One clarification, see the question."},
    )
    assert r.status_code == 200 and r.json()["status"] == "RETURNED"
    client_view = get(eng.client_user, audit, qid)
    clar = ans(client_view, "incident_contact")
    assert clar["review_status"] == "CLARIFICATION_NEEDED" and clar["review_note"]
    assert ans(client_view, "access_policy")["review_status"] is None  # only what to fix
    assert client_view["return_note"] == "One clarification, see the question."
    # Editing an answer clears its review; resubmit.
    r = answer(
        eng.client_user,
        audit,
        qid,
        "incident_contact",
        "CISO; deputy: IT manager",
        version=clar["version"],
    )
    assert r.status_code == 200 and r.json()["answer"]["review_status"] is None
    r = eng.client_user.post(
        f"/audits/{audit}/questionnaires/{qid}/submit",
        json={"version": get(eng.client_user, audit, qid)["version"]},
    )
    assert r.status_code == 200 and r.json()["status"] == "SUBMITTED"
    for key in ("access_review_frequency", "mfa_scope", "backup_exists", "incident_plan"):
        assert review(key, "ACCEPTED").status_code == 200
    assert review("incident_contact", "ACCEPTED").status_code == 200
    v = get(eng.lead, audit, qid)["version"]
    r = eng.lead.post(f"/audits/{audit}/questionnaires/{qid}/complete", json={"version": v})
    assert r.status_code == 200 and r.json()["status"] == "COMPLETED"
    # Nothing was decided for the auditor: no compliance assessment exists.
    assert (
        db.scalar(
            select(func.count())
            .select_from(ComplianceAssessment)
            .where(ComplianceAssessment.audit_id == audit)
        )
        == 0
    )
    # The assessment form shows the linked answers; the status stays the auditor's.
    linked = eng.lead.get(
        f"/audits/{audit}/questionnaires/linked",
        params={"framework": "iso_27001", "control_id": "A.5.15"},
    ).json()
    assert {x["question_key"] for x in linked} == {"access_policy", "access_policy_doc"}
    assert all(x["review_status"] == "ACCEPTED" for x in linked)
    counts = {
        (c["framework"], c["control_id"]): c["answers"]
        for c in eng.lead.get(f"/audits/{audit}/questionnaires/control-counts").json()
    }
    assert counts[("iso_27001", "A.5.15")] == 2 and ("iso_27001", "A.8.13") in counts
    assert (
        eng.client_admin.get(
            f"/audits/{audit}/questionnaires/linked",
            params={"framework": "iso_27001", "control_id": "A.5.15"},
        ).status_code
        == 404
    )
    # Full history, provider side only, append-only.
    history = eng.lead.get(f"/audits/{audit}/questionnaires/{qid}/history").json()
    actions = [h["action"] for h in history]
    assert {
        "create",
        "status",
        "answer",
        "clear_hidden",
        "upload",
        "review",
        "review_reset",
    } <= set(actions)
    assert eng.client_admin.get(f"/audits/{audit}/questionnaires/{qid}/history").status_code == 404
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("UPDATE questionnaire_events SET note = 'rewritten'"))
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(text("DELETE FROM questionnaire_events"))
    # Completed is final.
    assert answer(eng.client_user, audit, qid, "incident_notes", "x").status_code == 409
    assert db.scalar(
        select(Notification).where(
            Notification.user_id == eng.client_user.user.id,
            Notification.kind == "questionnaire_completed",
        )
    )


def test_report_snapshot_keeps_client_information_apart_and_escapes_it(
    eng: Engagement,  # noqa: F811
    audit: str,
    published: dict[str, Any],
    db: Session,
) -> None:
    from app.services.reports import render as rnd
    from app.services.reports import templates as rtpl
    from app.services.reports.snapshot import build_snapshot
    from tests.test_reports import _ctx

    qid = send(eng, audit, published["id"])["id"]
    fill(eng, audit, qid)
    evil = "<img src=x onerror=alert(1)>{{7*7}}"
    assert answer(eng.client_user, audit, qid, "incident_notes", evil).status_code == 200
    a = db.get(Audit, audit)
    assert a is not None
    snap = build_snapshot(db, a, as_of=datetime.now(UTC))
    assert snap["client_information"] == []  # not submitted yet: not in the report
    v = get(eng.client_user, audit, qid)["version"]
    assert (
        eng.client_user.post(
            f"/audits/{audit}/questionnaires/{qid}/submit", json={"version": v}
        ).status_code
        == 200
    )
    snap = build_snapshot(db, a, as_of=datetime.now(UTC))
    info = snap["client_information"]
    assert len(info) == 1 and info[0]["label"] == "QST-001" and info[0]["status"] == "SUBMITTED"
    notes = next(x for x in info[0]["answers"] if x["key"] == "incident_notes")
    assert notes["value"] == evil and notes["review"] is None
    assert all(x["key"] != "backup_last_restore_test" for x in info[0]["answers"])  # hidden
    # Verified evidence and compliance are untouched by client answers.
    assert snap["evidence"] == [] and all(
        c["status"] == "NOT_ASSESSED"
        for fw in snap["compliance"]["frameworks"]
        for c in fw["controls"]
    )
    template = rtpl.TEMPLATES[("compliance", 2)]
    # Sprint 09 made v3 (v2 + organisational risks) the current compliance template,
    # Sprint 10 v4 (v3 + client library documents) and Sprint 17 v5 (v4 + sources and
    # earlier non-compliances); all keep the client-information section of v2 unchanged.
    assert rtpl.CURRENT_TEMPLATE[rtpl.ReportKind.COMPLIANCE] == ("compliance", 5)
    v2_keys = rtpl.TEMPLATES[("compliance", 2)].section_keys()
    v3_keys = rtpl.TEMPLATES[("compliance", 3)].section_keys()
    v4_keys = rtpl.TEMPLATES[("compliance", 4)].section_keys()
    assert "client_information" in v3_keys and "client_information" in v4_keys
    assert [k for k in v3_keys if k != "risk_summary"] == v2_keys
    assert [k for k in v4_keys if k != "library_documents"] == v3_keys
    assert "client_information" not in rtpl.TEMPLATES[("compliance", 1)].section_keys()
    for lang in ("ro", "en"):
        doc = rtpl.build(template, _ctx(snap, lang, False), template.section_keys())
        html = rnd.render_html(doc).decode()
        assert "<img src=x" not in html and "&lt;img src=x onerror=alert(1)&gt;" in html
        assert (
            "Informații furnizate de client" if lang == "ro" else "Information provided"
        ) in html
        assert rnd.render_pdf(doc)[:4] == b"%PDF"


def test_isolation_permissions_and_visibility(
    eng: Engagement,  # noqa: F811
    audit: str,
    published: dict[str, Any],
    make_org: Any,
    privileged: Any,  # noqa: F811
    db: Session,
) -> None:
    # A DRAFT is invisible to the client.
    r = eng.lead.post(
        f"/audits/{audit}/questionnaires",
        json={"template_version_id": published["id"], "due_date": str(today() + timedelta(days=3))},
    )
    assert r.status_code == 201 and r.json()["status"] == "DRAFT"
    draft = r.json()
    assert eng.client_admin.get(f"/audits/{audit}/questionnaires").json() == []
    assert eng.client_admin.get(f"/audits/{audit}/questionnaires/{draft['id']}").status_code == 404
    # Another tenant sees nothing of the audit.
    stranger = privileged(make_org(OrganizationKind.CLIENT, name="Stranger"), Role.CLIENT_ADMIN)
    assert stranger.get(f"/audits/{audit}/questionnaires").status_code == 404
    assert stranger.get(f"/audits/{audit}/questionnaires/{draft['id']}").status_code == 404
    assert answer(stranger, audit, draft["id"], "access_policy", "yes").status_code == 404
    # The questionnaire id of one audit is not reachable through another audit (IDOR).
    other_audit = str(create_audit(eng)["id"])
    assert eng.lead.get(f"/audits/{other_audit}/questionnaires/{draft['id']}").status_code == 404
    # Only published versions of the audit's own provider organisation can be sent.
    t2 = new_template(eng.lead, eng.provider.id, name="Unpublished")
    r = eng.lead.post(
        f"/audits/{audit}/questionnaires",
        json={"template_version_id": draft_of(eng.lead, t2)["id"], "due_date": str(today())},
    )
    assert r.status_code == 422 and code(r) == "questionnaire.invalid_template"
    foreign_org = make_org(OrganizationKind.PROVIDER, name="Firm B")
    foreign_lead = privileged(foreign_org, Role.LEAD_AUDITOR)
    foreign = publish(foreign_lead, new_template(foreign_lead, foreign_org.id))
    r = eng.lead.post(
        f"/audits/{audit}/questionnaires",
        json={"template_version_id": foreign["id"], "due_date": str(today())},
    )
    assert r.status_code == 422 and code(r) == "questionnaire.invalid_template"
    versions = eng.lead.get(f"/audits/{audit}/questionnaire-versions").json()
    assert [v["id"] for v in versions] == [published["id"]]
    # Validation of the engagement fields.
    r = eng.lead.post(
        f"/audits/{audit}/questionnaires",
        json={"template_version_id": published["id"], "due_date": str(today() - timedelta(days=1))},
    )
    assert r.status_code == 422 and code(r) == "questionnaire.due_in_past"
    r = eng.lead.post(
        f"/audits/{audit}/questionnaires",
        json={
            "template_version_id": published["id"],
            "due_date": str(today()),
            "assignee_user_id": str(eng.auditor.user.id),
        },
    )
    assert r.status_code == 422 and code(r) == "questionnaire.invalid_assignee"
    # A provider auditor outside the team has no questionnaire rights; in the team, yes.
    assert eng.auditor.get(f"/audits/{audit}/questionnaire-versions").status_code in (403, 404)
    r = eng.lead.post(
        f"/audits/{audit}/team",
        json={"user_id": str(eng.auditor.user.id), "role": "compliance_specialist"},
    )
    assert r.status_code == 201, r.text
    assert eng.auditor.get(f"/audits/{audit}/questionnaire-versions").status_code == 200
    # A client viewer reads but cannot answer.
    viewer = privileged(eng.client, Role.VIEWER)
    sent = send(eng, audit, published["id"])
    assert viewer.get(f"/audits/{audit}/questionnaires/{sent['id']}").status_code == 200
    assert answer(viewer, audit, sent["id"], "access_policy", "yes").status_code == 403
    # Cancel (provider, with a reason); final.
    r = eng.lead.post(
        f"/audits/{audit}/questionnaires/{sent['id']}/cancel",
        json={"version": sent["version"], "note": "Replaced by a shorter one"},
    )
    assert r.status_code == 200 and r.json()["status"] == "CANCELLED"
    assert answer(eng.client_user, audit, sent["id"], "access_policy", "yes").status_code == 409
    # Idempotency key: same key, same questionnaire.
    headers = {**eng.lead.headers(), "Idempotency-Key": "qst-create-0001"}
    body = {"template_version_id": published["id"], "due_date": str(today() + timedelta(days=3))}
    r1 = eng.lead.client.post(f"{API}/audits/{audit}/questionnaires", json=body, headers=headers)
    r2 = eng.lead.client.post(f"{API}/audits/{audit}/questionnaires", json=body, headers=headers)
    assert r1.status_code == 201 and r1.json()["id"] == r2.json()["id"]
    # A published version referenced by a questionnaire cannot be removed.
    with pytest.raises(DBAPIError), db.begin_nested():
        db.execute(
            text("DELETE FROM questionnaire_template_versions WHERE id = :v"),
            {"v": published["id"]},
        )
    assert db.get(QuestionnaireTemplateVersion, published["id"]) is not None


def test_deadline_reminders_and_dashboards(
    eng: Engagement,  # noqa: F811
    audit: str,
    published: dict[str, Any],
    db: Session,
) -> None:
    qn = send(
        eng,
        audit,
        published["id"],
        due_date=str(today() + timedelta(days=1)),
        assignee_user_id=str(eng.client_user.user.id),
    )
    first = maintenance.run(db)
    assert first["questionnaires_due"] == 1
    assert maintenance.run(db)["questionnaires_due"] == 0  # once per due date
    assert db.scalar(
        select(Notification).where(
            Notification.user_id == eng.client_user.user.id,
            Notification.kind == "deadline_approaching",
            Notification.dedupe_key.like(f"deadline:questionnaire:{qn['id']}:%"),
        )
    )
    lead = {c["key"]: c["value"] for c in eng.lead.get("/dashboards/lead").json()["counters"]}
    assert lead["questionnaires_open"] == 1 and lead["questionnaires_to_review"] == 0
    client = eng.client_admin.get("/dashboards/client").json()
    cc = {c["key"]: c["value"] for c in client["counters"]}
    assert cc["open_questionnaires"] == 1 and cc["overdue_questionnaires"] == 0
    assert client["items"]["questionnaires"][0]["reference"] == "QST-001"
