"""Common types for operations, and the cancellation machinery.

Cancellation model (Sprint 04.2)
--------------------------------
Python cannot kill a thread, so cancellation is cooperative *plus* forced I/O abort:

* every operation calls ``ctx.check()`` before each network call (stop, task deadline,
  operation deadline);
* every socket an operation opens is registered with the task's ``CancelScope``; every
  external process (Nmap) too. When the task is cancelled, or the operation/task
  deadline passes, a watchdog thread shuts the registered sockets down and kills the
  registered process groups, so a blocked ``recv``/``connect``/TLS handshake returns
  with an error within the watchdog period instead of waiting for the peer;
* each network call has its own timeout (``ctx.timeout()``), never longer than what is
  left of the operation and of the task;
* DNS queries made through dnspython use sockets the agent does not own: they cannot
  be aborted mid-flight and are instead bounded by ``DNS_QUERY_TIMEOUT``;
* if the worker thread still does not return after cancellation (a library blocking
  somewhere the agent cannot reach), the runner reports it and the process exits so the
  service manager can restart it cleanly (see ``runner.WORKER_STOP_GRACE``).

None of this makes cancellation *instantaneous*: the guarantees are the bounds above.
"""

from __future__ import annotations

import contextlib
import os
import signal
import socket
import subprocess
import threading
import time
from collections.abc import Iterator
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


# Upper bound of one DNS query (dnspython sockets cannot be aborted from outside).
DNS_QUERY_TIMEOUT = 5.0
# How often the watchdog checks for cancellation and expired deadlines.
WATCHDOG_PERIOD = 0.1
# Wall-clock budget of one operation, as a multiple of the per-call timeout
# (``per_check_timeout_seconds``): roughly the number of network calls it makes.
# ``None``: the operation is bounded by the task deadline only.
OPERATION_BUDGET_CALLS: dict[str, float | None] = {
    "dns.records": 7,
    "dns.security": 4,
    "tls.certificate": 2,
    "tls.protocols": 4,
    "http.headers": 2,
    "http.redirects": 6,
    "tcp.connect": None,  # Nmap has its own --host-timeout, enforced again below
    "web.passive": 3,
    "discovery.sweep": None,
}


class Cancelled(Exception):
    """The task was stopped (emergency stop, revocation, deadline)."""


class CancelScope:
    """Registry of the sockets and processes an execution currently has open."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sockets: set[socket.socket] = set()
        self._procs: set[subprocess.Popen[str]] = set()
        self.aborts: list[str] = []  # why I/O was forcibly aborted (for the report)

    @contextlib.contextmanager
    def track_socket(self, sock: socket.socket) -> Iterator[socket.socket]:
        with self._lock:
            self._sockets.add(sock)
        try:
            yield sock
        finally:
            with self._lock:
                self._sockets.discard(sock)

    def add_socket(self, sock: socket.socket) -> None:
        with self._lock:
            self._sockets.add(sock)

    def discard_socket(self, sock: socket.socket) -> None:
        with self._lock:
            self._sockets.discard(sock)

    @contextlib.contextmanager
    def track_process(self, proc: subprocess.Popen[str]) -> Iterator[subprocess.Popen[str]]:
        with self._lock:
            self._procs.add(proc)
        try:
            yield proc
        finally:
            with self._lock:
                self._procs.discard(proc)

    @property
    def open_sockets(self) -> int:
        with self._lock:
            return len(self._sockets)

    def abort(self, reason: str) -> int:
        """Shut down every registered socket and kill every registered process group.

        Returns how many resources were aborted. Safe to call repeatedly and from any
        thread; the owning operation sees an ``OSError`` on its next/blocked call.
        """
        with self._lock:
            socks, procs = list(self._sockets), list(self._procs)
        for sock in socks:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                sock.close()
        for proc in procs:
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    os.killpg(proc.pid, signal.SIGKILL)  # own session: nmap + children
                with contextlib.suppress(OSError):
                    proc.kill()
        if socks or procs:
            self.aborts.append(reason)
        return len(socks) + len(procs)


class CancelToken(threading.Event):
    """Cancel event shared by the runner and the worker thread.

    Carries the ``CancelScope`` (so the runner can abort blocked I/O directly), the
    reason, and the results collected so far (so a worker that never returns still
    leaves its finished results behind).
    """

    def __init__(self) -> None:
        super().__init__()
        self.scope = CancelScope()
        self.reason: str | None = None
        self.requested_at: float | None = None  # monotonic
        self.results: list[OpResult] = []

    def cancel(self, reason: str) -> None:
        if not self.is_set():
            self.reason = reason
            self.requested_at = time.monotonic()
            self.set()
        self.scope.abort(reason)


@dataclass
class OpContext:
    guard: Guard
    resolver: Resolver
    limits: dict[str, Any]
    options: RuntimeOptions
    cancel: threading.Event = field(default_factory=threading.Event)
    deadline: float = 0.0  # monotonic, whole task
    payload: dict[str, Any] = field(default_factory=dict)
    scope: CancelScope = field(default_factory=CancelScope)
    op_deadline: float = 0.0  # monotonic, current operation
    op_timed_out: bool = False
    cancel_reason: str | None = None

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

    def begin_operation(self, name: str) -> None:
        """Start the wall-clock budget of one operation."""
        calls = OPERATION_BUDGET_CALLS.get(name, 4)
        self.op_timed_out = False
        self.op_deadline = (
            0.0 if calls is None else time.monotonic() + self.per_check_timeout * calls
        )

    def end_operation(self) -> None:
        self.op_deadline = 0.0

    def reason(self) -> str:
        return self.cancel_reason or getattr(self.cancel, "reason", None) or "stopped"

    def check(self) -> None:
        """Raise ``Cancelled`` on stop or task deadline; refuse new calls once the
        operation's own budget is spent (``op_timed_out`` is then reported)."""
        if self.cancel.is_set():
            raise Cancelled(self.reason())
        now = time.monotonic()
        if self.deadline and now > self.deadline:
            self._expire()
            raise Cancelled("deadline")
        if self.op_deadline and now > self.op_deadline:
            self.op_timed_out = True
            raise OperationTimeout("operation_timeout")

    def timeout(self, cap: float | None = None) -> float:
        """Timeout of one network call: never beyond the operation or task deadline."""
        now = time.monotonic()
        limits = [self.per_check_timeout]
        if cap is not None:
            limits.append(cap)
        if self.deadline:
            limits.append(self.deadline - now)
        if self.op_deadline:
            limits.append(self.op_deadline - now)
        return max(0.5, min(limits))

    def connect(self, host: str, port: int) -> tuple[socket.socket, Any]:
        """Guard-validated connection whose socket is registered for abort."""
        self.check()
        sock, addr = self.guard.connect(host, port, self.timeout())
        self.scope.add_socket(sock)
        return sock, addr

    def release(self, sock: socket.socket) -> None:
        self.scope.discard_socket(sock)
        with contextlib.suppress(OSError):
            sock.close()

    def _expire(self) -> None:
        """Task deadline passed: cancel the whole task (whoever notices first)."""
        self.cancel_reason = "deadline"
        if isinstance(self.cancel, CancelToken):
            self.cancel.cancel("deadline")
        else:
            self.cancel.set()
        self.scope.abort("deadline")

    def watchdog_tick(self) -> None:
        """Called periodically from the watchdog thread (not from the operation)."""
        now = time.monotonic()
        if self.cancel.is_set():
            self.scope.abort(self.reason())
        elif self.deadline and now > self.deadline:
            self._expire()
        elif self.op_deadline and now > self.op_deadline:
            self.op_timed_out = True
            self.scope.abort("operation_timeout")


class OperationTimeout(Exception):
    """The current operation exceeded its own wall-clock budget (task continues)."""


class Watchdog:
    """Background thread that enforces stop and deadlines on blocked I/O."""

    def __init__(self, ctx: OpContext, period: float = WATCHDOG_PERIOD) -> None:
        self.ctx = ctx
        self.period = period
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._run, name="cancel-watchdog", daemon=True)

    def __enter__(self) -> Watchdog:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._done.set()
        self._thread.join(2)

    def _run(self) -> None:
        while not self._done.wait(self.period):
            self.ctx.watchdog_tick()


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
