"""Common types for operations."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from cyberaudit_agent import __version__
from cyberaudit_agent.config import RuntimeOptions
from cyberaudit_agent.netguard import Guard, Resolver

SUCCESS, FAILED, INCOMPLETE, UNAVAILABLE, UNKNOWN = (
    "success",
    "failed",
    "incomplete",
    "unavailable",
    "unknown",
)


class Cancelled(Exception):
    """The task was stopped (emergency stop, revocation, deadline)."""


@dataclass
class OpContext:
    guard: Guard
    resolver: Resolver
    limits: dict[str, Any]
    options: RuntimeOptions
    cancel: threading.Event = field(default_factory=threading.Event)
    deadline: float = 0.0  # monotonic
    payload: dict[str, Any] = field(default_factory=dict)

    @property
    def per_check_timeout(self) -> float:
        return float(self.limits.get("per_check_timeout_seconds", 20))

    @property
    def max_bytes(self) -> int:
        return int(self.limits.get("max_response_bytes", 1_048_576))

    @property
    def max_redirects(self) -> int:
        return min(int(self.limits.get("max_redirects", 5)), 5)

    def port(self, port: int) -> int:
        """Port actually connected to (test port map only exists in test environments)."""
        return self.options.test_port_map.get(port, port)

    def check(self) -> None:
        if self.cancel.is_set():
            raise Cancelled("stopped")
        if self.deadline and time.monotonic() > self.deadline:
            raise Cancelled("deadline")

    def timeout(self) -> float:
        remaining = self.deadline - time.monotonic() if self.deadline else self.per_check_timeout
        return max(1.0, min(self.per_check_timeout, remaining))


@dataclass
class OpResult:
    operation: str
    target: str
    outcome: str
    raw: dict[str, Any]
    scanner_name: str = "cyberaudit-agent"
    scanner_version: str = __version__
    error_code: str | None = None
    collected_at: str = field(
        default_factory=lambda: datetime.now(UTC).replace(microsecond=0).isoformat()
    )
