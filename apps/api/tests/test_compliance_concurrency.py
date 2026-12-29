"""Sprint 17 — compliance under real concurrency on PostgreSQL.

Same method as tests/test_client_fix_concurrency.py: committed data, one HTTP client and
one database connection per thread, all requests released at the same instant. Commits are
real here, so the deferred database check on sources runs too.

    CA_RUN_CONCURRENCY=1 pytest tests/test_compliance_concurrency.py
"""

from __future__ import annotations

import os
from typing import Any

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.rbac import Role
from app.models import (
    AuditControlList,
    ClientFix,
    ClientFixOccurrence,
    ComplianceAssessment,
    ComplianceAssessmentSource,
    ControlListOffer,
)
from tests.test_client_fix_concurrency import N, _post
from tests.test_client_fixes import Fixes
from tests.test_compliance_following import assess, nis2, ok, second, send_file
from tests.test_report_concurrency import app, connection, db, race, twin  # noqa: F401
from tests.test_reports import (  # noqa: F401
    Rep,
    act,
    cloud,
    confirm,
    decide_all,
    eng,
    generate,
    new_report,
    privileged,
    rep,
    sandbox,
    to_audit_review,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)


def _count(db: Session, model: Any) -> int:  # noqa: F811
    db.expire_all()
    return db.scalar(select(func.count()).select_from(model)) or 0


def test_two_colleagues_and_two_lists(
    rep: Rep,  # noqa: F811
    db: Session,  # noqa: F811
    privileged: Any,  # noqa: F811
) -> None:
    e, aid = rep.e, rep.audit_id
    a = nis2(e.lead, aid)[0]
    leads = [twin(e.lead) for _ in range(N)]
    # Everyone starts from the same page: one conclusion is recorded, the others are told.
    out = race([(lambda c=c: assess(c, aid, a, "COMPLIANT", previous_id=None)) for c in leads])
    assert sorted(r.status_code for r in out) == [201] + [409] * (N - 1)
    # Without that check they queue: none is lost and one is the latest.
    out = race([(lambda c=c: assess(c, aid, a, "NON_COMPLIANT")) for c in leads])
    assert {r.status_code for r in out} == {201}
    times = list(db.scalars(select(ComplianceAssessment.assessed_at).order_by("assessed_at")))
    assert len(times) == len(set(times)) == N + 1
    assert _count(db, ComplianceAssessmentSource) == 1

    # Two lists for one framework: the first assessment fixes one, the other is refused.
    admin = privileged(e.provider, Role.ORG_ADMIN)
    firm = ok(send_file(admin, e.provider.id), 200)["catalog_id"]
    theirs = ok(send_file(e.client_admin, e.client.id), 200)["catalog_id"]
    base = f"/organizations/{e.client.id}/compliance/catalogs/{theirs}/offers"
    admins = [twin(e.client_admin) for _ in range(N)]
    out = race([(lambda c=c: _post(c, base, {"audit_id": aid})) for c in admins])
    assert {r.status_code for r in out} == {201} and _count(db, ControlListOffer) == 1
    out = race(
        [
            (
                lambda c=c, x=x: assess(  # type: ignore[misc]
                    c, aid, "G.1", "NON_COMPLIANT", "dora", list_id=x
                )
            )
            for c, x in zip(leads, [firm, theirs] * (N // 2), strict=True)
        ]
    )
    assert sorted(r.status_code for r in out) == [201] * (N // 2) + [409] * (N // 2)
    assert _count(db, AuditControlList) == 2

    # An offer is withdrawn at the instant the audit starts to use the list.
    other = second(rep, db)
    offer = _post(e.client_admin, base, {"audit_id": other.audit_id}).json()["lists"][0]["offers"]
    oid = next(o["id"] for o in offer if o["audit"]["id"] == other.audit_id)
    used, away = race(
        [
            lambda: assess(
                leads[0], other.audit_id, "G.1", "NON_COMPLIANT", "dora", list_id=theirs
            ),
            lambda: _post(admins[0], f"{base}/{oid}/withdraw", {}),
        ]
    )
    assert (used.status_code, away.status_code) in ((201, 409), (422, 200)), used.text + away.text


def test_the_database_wants_a_source_at_commit(rep: Rep, db: Session) -> None:  # noqa: F811
    a = nis2(rep.e.lead, rep.audit_id)[0]
    ok(assess(rep.e.lead, rep.audit_id, a, "COMPLIANT"))
    before = _count(db, ComplianceAssessment)
    db.execute(
        text(
            "INSERT INTO compliance_assessments (id, audit_id, organization_id, catalog_version,"
            " framework, framework_version, control_id, applicable, status, justification,"
            " evidence_refs, finding_refs, assessed_by_user_id, assessed_at)"
            " SELECT gen_random_uuid(), audit_id, organization_id, catalog_version, framework,"
            " framework_version, control_id, applicable, status, justification, '[]', '[]',"
            " assessed_by_user_id, now() FROM compliance_assessments WHERE audit_id = :a"
        ),
        {"a": rep.audit_id},
    )
    with pytest.raises(DBAPIError, match="needs a source"):
        db.commit()
    db.rollback()
    assert _count(db, ComplianceAssessment) == before


def test_publication_and_completion_at_the_same_instant(
    rep: Rep,  # noqa: F811
    db: Session,  # noqa: F811
    sandbox: None,  # noqa: F811
) -> None:
    """Whichever comes last brings the non-compliance in, once."""
    e = rep.e
    cl = Fixes(e.client_admin, e.client.id)
    for n in range(4):
        r = rep if n == 0 else second(rep, db)
        control = nis2(e.lead, r.audit_id)[n]
        ok(assess(e.lead, r.audit_id, control, "NON_COMPLIANT"))
        to_audit_review(r)
        rid = new_report(r, "compliance")
        vid = str(generate(r, rid)["id"])
        ok(act(r, e.lead, rid, vid, "submit"), 200)
        decide_all(r, rid, vid)
        ok(act(r, e.lead, rid, vid, "complete_review"), 200)
        ok(act(r, r.reviewer, rid, vid, "approve", "Reviewed independently."), 200)
        body = confirm(r, rid, vid)
        ok(e.lead.post(f"{r.base}/{rid}/versions/{vid}/signature", json=body), 200)
        db.rollback()
        done, shown = race(
            [
                lambda r=r: _post(  # type: ignore[misc]
                    r.reviewer, f"/audits/{r.audit_id}/transitions", {"to_status": "COMPLETED"}
                ),
                lambda r=r, rid=rid, vid=vid: _post(  # type: ignore[misc]
                    twin(e.lead),
                    f"{r.base}/{rid}/versions/{vid}/transition",
                    {"action": "publish"},
                ),
            ]
        )
        assert (done.status_code, shown.status_code) == (200, 200), done.text + shown.text
        entries = [x for x in cl.all()["entries"] if x["kind"] == "compliance"]
        assert len(entries) == n + 1
    occurrences = db.scalars(
        select(ClientFixOccurrence.assessment_id).where(
            ClientFixOccurrence.organization_id == e.client.id,
            ClientFixOccurrence.assessment_id.is_not(None),
        )
    ).all()
    assert len(occurrences) == len(set(occurrences)) == 4
    # This client's: other suites leave their own entries in the same database.
    numbers = sorted(
        db.scalars(select(ClientFix.number).where(ClientFix.organization_id == e.client.id))
    )
    assert numbers == list(range(1, len(numbers) + 1))
