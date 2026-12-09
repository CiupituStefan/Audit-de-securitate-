"""Greenbone / OpenVAS adapter — INCOMPLETE, disabled.

Status: this release contains only the integration boundary. No profile references
``greenbone.scan``, the platform keeps it behind the ``greenbone_enabled`` feature flag
(off), and this adapter refuses to run. A real integration (GMP over TLS with a
dedicated service account, an approved low-impact scan config, target validation
through the guard, job tracking and report import) has **not** been built or tested,
and must not be reported as available.
"""

from __future__ import annotations

from cyberaudit_agent.operations.base import UNAVAILABLE, OpContext, OpResult


def scan(ctx: OpContext, host: str) -> OpResult:
    del ctx
    return OpResult(
        "greenbone.scan",
        host,
        UNAVAILABLE,
        {"host": host, "status": "integration_not_implemented"},
        scanner_name="greenbone",
        scanner_version="n/a",
        error_code="integration_not_implemented",
    )
