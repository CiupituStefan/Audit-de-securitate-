"""A completed or cancelled audit does not change (Sprint 16, R86).

One dependency on every router with ``/audits/{audit_id}`` in its paths: a request that
would change something is refused (409 ``audit.closed``) unless it is on the short list
below, with its reason. ``tests/test_frozen_audits.py`` fails when a new write endpoint
inside an audit is not covered. The services keep their own checks.

The audit's row is locked in share mode until the request commits, so a change that
started before the completion finishes first, and one that starts during it sees the
completed audit.
"""

from __future__ import annotations

import uuid

from fastapi import Depends, Request
from sqlalchemy import select

from app.api.deps import DB, UNSAFE_METHODS, CurrentAuth
from app.api.ratelimit import WriteLimit
from app.core.audit_domain import TERMINAL_STATUSES, AuditStatus
from app.models import Audit
from app.services.audits import ensure_not_terminal
from app.services.engagement_access import load_audit_access

BASE = "/audits/{audit_id}"
DONE = frozenset({AuditStatus.COMPLETED})
ENDED = TERMINAL_STATUSES

_FOLLOW_UP = "remediation continues after the audit; its conclusions do not change"
_REPORT = "a report has its own frozen workflow; it is signed and published after the audit"

# (method, path inside the audit) -> (statuses in which it still works, why)
STILL_WORKS: dict[tuple[str, str], tuple[frozenset[AuditStatus], str]] = {
    ("POST", "/transitions"): (ENDED, "no transition leaves a final status (409)"),
    ("POST", "/technical/stop"): (ENDED, "a safety stop is never refused"),
    ("POST", "/technical/tasks/{task_id}/stop"): (ENDED, "a safety stop is never refused"),
    ("POST", "/technical/evidence/{evidence_id}/verify"): (
        ENDED,
        "checks the integrity of the stored evidence; writes only to the audit log",
    ),
    ("POST", "/conversations/{conversation_id}/messages/{message_id}/receipts"): (
        ENDED,
        "records that a message was read",
    ),
    **{
        ("POST", f"/vulnerabilities/{path}"): (DONE, _FOLLOW_UP)
        for path in (
            "{match_id}/remediation",
            "{match_id}/remediation/plan",
            "{match_id}/remediation/progress",
            "{match_id}/remediation/request-retest",
            "{match_id}/retests",
            "{match_id}/close",
            "{match_id}/comments",
            "{match_id}/documents",
            "{match_id}/exceptions",
            "exceptions/{exc_id}/decision",
            "exceptions/{exc_id}/revoke",
        )
    },
    **{
        (method, f"/reports{path}"): (ENDED, _REPORT)
        for method, path in (
            ("POST", ""),
            ("POST", "/{report_id}/versions"),
            ("PATCH", "/{report_id}/versions/{version_id}"),
            ("POST", "/{report_id}/versions/{version_id}/decisions"),
            ("POST", "/{report_id}/versions/{version_id}/transition"),
            ("POST", "/{report_id}/versions/{version_id}/signature"),
            ("POST", "/{report_id}/versions/{version_id}/signature/cancel"),
            ("POST", "/{report_id}/versions/{version_id}/render-jobs"),
            ("POST", "/{report_id}/versions/{version_id}/render-jobs/{job_id}/cancel"),
        )
    },
    ("POST", "/client-fixes/{entry_id}/files"): (DONE, _FOLLOW_UP),
    ("POST", "/client-fixes/{entry_id}/verifications"): (DONE, _FOLLOW_UP),
}
# These change the audit's own row: they take its lock themselves.
CHANGES_THE_AUDIT = {("POST", "/transitions"), ("PATCH", "")}


def _refuse_when_ended(
    request: Request, auth: CurrentAuth, db: DB, _limit: None = WriteLimit
) -> None:
    raw = request.path_params.get("audit_id")
    if request.method not in UNSAFE_METHODS or raw is None:
        return
    try:
        audit_id = uuid.UUID(str(raw))
    except ValueError:
        return  # the endpoint answers 422
    key = (request.method, inside(request.scope["route"].path))
    audit = load_audit_access(db, auth, audit_id).audit  # 404 for everyone else
    if key not in CHANGES_THE_AUDIT:
        db.scalar(
            select(Audit)
            .where(Audit.id == audit_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
    if key in STILL_WORKS and audit.status in STILL_WORKS[key][0]:
        return
    ensure_not_terminal(audit)


def inside(path: str) -> str:
    return path.split(BASE, 1)[-1]


FrozenWhenEnded = Depends(_refuse_when_ended)
