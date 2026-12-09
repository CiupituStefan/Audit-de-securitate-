"""Sprint 04.1: Greenbone/OpenVAS is INCOMPLETE and must stay unreachable.

These assertions document the status; they must be changed only together with a real
integration and real tests (see docs/TECHNICAL_ENGINE.md, integration status).
"""

from __future__ import annotations

from cyberaudit_agent.operations import REGISTRY, greenbone
from cyberaudit_agent.operations.base import UNAVAILABLE
from cyberaudit_agent.profiles import REGISTRY as PROFILES


def test_greenbone_is_not_executable() -> None:
    assert "greenbone.scan" not in REGISTRY
    assert all("greenbone.scan" not in p.operations for p in PROFILES.values())
    r = greenbone.scan(None, "10.0.0.10")  # type: ignore[arg-type]
    assert r.outcome == UNAVAILABLE and r.error_code == "integration_not_implemented"
