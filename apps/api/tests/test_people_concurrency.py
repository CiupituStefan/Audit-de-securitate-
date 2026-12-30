"""Sprint 19 — people leaving, under real concurrency.

Same method as tests/test_report_concurrency.py: committed data, one connection per
request, all requests released at the same instant.

    CA_RUN_CONCURRENCY=1 pytest tests/test_people_concurrency.py
"""

from __future__ import annotations

import os
from typing import Any

import pytest
from sqlalchemy.orm import Session

from app.core.rbac import OrganizationKind, Role
from app.services import administrators
from tests.test_audits import privileged  # noqa: F401
from tests.test_report_concurrency import (  # noqa: F401
    app,
    connection,
    db,
    deadlocks,
    race,
    twin,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)


def test_two_administrators_cannot_deactivate_each_other(
    make_org: Any,
    privileged: Any,  # noqa: F811
    db: Session,  # noqa: F811
) -> None:
    def once() -> None:
        org = make_org(OrganizationKind.CLIENT)
        a, b = privileged(org, Role.CLIENT_ADMIN), privileged(org, Role.CLIENT_ADMIN)
        root = privileged(None, None, platform_admin=True)
        db.commit()
        base = f"/organizations/{org.id}/members"
        out = race(
            [
                lambda: a.patch(f"{base}/{b.user.id}", json={"is_active": False}),
                lambda: b.patch(f"{base}/{a.user.id}", json={"is_active": False}),
                # and an account closed at the same moment, on the platform's side
                lambda: root.post(f"/admin/users/{a.user.id}/deactivate"),
            ]
        )
        for r in out:
            assert not isinstance(r, Exception), repr(r)
        got = [r.status_code for r in out]
        # Either b goes (and then nobody may touch a), or a does, once or twice over.
        assert (got[0] == 200) != (200 in got[1:]), got
        db.expire_all()
        assert administrators.without_admin(db, [org.id]) == set()

    for _ in range(4):
        once()
