"""Sprint 04.2 — cancellation safety, against real local sockets and processes.

Hostile but local test peers (nothing outside this machine is contacted):

* ``Tarpit``: a TCP server on the test address that accepts and then never answers
  (``silent``) or answers one byte at a time forever (``drip``: defeats per-call socket
  timeouts, so only a wall-clock deadline can end it);
* ``DnsBlackhole``: a UDP socket that receives DNS queries and never replies.

What is asserted is the *bound*: how long after a stop (or a deadline) the operation
really returns, and that its socket was closed (the peer sees the connection end).
"""

from __future__ import annotations

import dataclasses
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from cyberaudit_agent import runner as runner_mod
from cyberaudit_agent.config import Paths, RuntimeOptions
from cyberaudit_agent.envelope import NonceStore, verify
from cyberaudit_agent.operations import dns_ops, http_ops, tcp_ops, tls_ops
from cyberaudit_agent.operations.base import (
    INCOMPLETE,
    SUCCESS,
    Cancelled,
    CancelToken,
    OperationTimeout,
    OpResult,
    Watchdog,
)
from tests.targets import TARGET_IP, LocalDns, ensure_target_ip
from tests.test_envelope import payload, sign, state
from tests.test_operations import HOST, ctx_for

reason = ensure_target_ip()
pytestmark = pytest.mark.skipif(reason is not None, reason=reason or "")


class Tarpit:
    def __init__(self, mode: str = "silent") -> None:
        self.mode = mode
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((TARGET_IP, 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.accepted = 0
        self.closed_by_peer = threading.Event()  # the client closed its end
        self._stop = threading.Event()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.accepted += 1
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        conn.settimeout(0.1)
        payload = b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 100_000
        i = 0
        while not self._stop.is_set():
            if self.mode == "drip" and i < len(payload):
                try:
                    conn.send(payload[i : i + 1])
                except OSError:
                    self.closed_by_peer.set()
                    return
                i += 1
            try:
                data = conn.recv(4096)
                if data == b"":
                    self.closed_by_peer.set()
                    return
            except TimeoutError:
                pass
            except OSError:
                self.closed_by_peer.set()
                return
            time.sleep(0.2 if self.mode == "drip" else 0)
        conn.close()

    def stop(self) -> None:
        self._stop.set()
        self.sock.close()


class DnsBlackhole:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.queries = 0
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                self.sock.recvfrom(4096)
            except OSError:
                return
            self.queries += 1  # ...and never answer

    def stop(self) -> None:
        self.sock.close()


@pytest.fixture
def dns() -> Any:
    d = LocalDns({HOST: {"A": [TARGET_IP]}}).start()
    yield d
    d.stop()


def _ctx(dns: Any, pit: Tarpit, **limits: Any) -> Any:
    web = SimpleNamespace(http_port=pit.port, https_port=pit.port)
    return ctx_for(web, dns, **limits)  # type: ignore[arg-type]


def _run(func: Any, ctx: Any, *args: Any) -> tuple[Any, float]:
    """Run an operation with the watchdog, as ``execute`` does; return (result|exc, s)."""
    start = time.monotonic()
    with Watchdog(ctx):
        try:
            out: Any = func(ctx, *args)
        except Exception as exc:
            out = exc
    return out, time.monotonic() - start


def test_stop_interrupts_a_blocking_http_read(dns: Any) -> None:
    """Before 04.2 this read waited for the full per-call timeout (30 s here)."""
    pit = Tarpit("silent")
    try:
        ctx = _ctx(dns, pit, per_check_timeout_seconds=30)
        threading.Timer(0.5, ctx.cancel.set).start()
        out, elapsed = _run(http_ops.headers, ctx, HOST)
        assert isinstance(out, Cancelled), out
        assert elapsed < 0.5 + 1.0, elapsed  # watchdog period 0.1 s + margin
        assert pit.closed_by_peer.wait(2), "the socket was not closed"
        assert ctx.scope.open_sockets == 0 and "stopped" in ctx.scope.aborts
    finally:
        pit.stop()


def test_slow_drip_is_bounded_by_the_operation_deadline(dns: Any) -> None:
    """One byte every 0.2 s never trips a per-call timeout; the operation budget does."""
    pit = Tarpit("drip")
    try:
        ctx = _ctx(dns, pit, per_check_timeout_seconds=1)
        ctx.begin_operation("http.headers")  # budget: 2 calls x 1 s
        out, elapsed = _run(http_ops.headers, ctx, HOST)
        assert isinstance(out, OperationTimeout | OpResult), out
        if isinstance(out, OpResult):
            assert out.outcome != SUCCESS
        assert ctx.op_timed_out and "operation_timeout" in ctx.scope.aborts
        assert elapsed < 2 + 1.0, elapsed
        assert pit.closed_by_peer.wait(2)
        assert not ctx.cancel.is_set()  # the task itself goes on with the next operation
    finally:
        pit.stop()


def test_tls_handshake_timeout_and_stop_during_handshake(dns: Any) -> None:
    pit = Tarpit("silent")  # accepts TCP, never sends a ServerHello
    try:
        ctx = _ctx(dns, pit, per_check_timeout_seconds=1)
        out, elapsed = _run(tls_ops.certificate, ctx, HOST)
        assert isinstance(out, OpResult) and out.outcome == "unavailable", out
        assert out.error_code == "tls_unreachable" and elapsed < 1 + 1.0, elapsed

        ctx = _ctx(dns, pit, per_check_timeout_seconds=30)
        threading.Timer(0.4, ctx.cancel.set).start()
        out, elapsed = _run(tls_ops.certificate, ctx, HOST)
        assert elapsed < 0.4 + 1.0, elapsed
        # The aborted handshake surfaces as an error result; execute() then marks it
        # interrupted (see test_runner_reports_a_confirmed_stop_*).
        assert isinstance(out, OpResult | Cancelled)
    finally:
        pit.stop()


def test_dns_timeout_is_bounded_and_not_reported_as_absence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hole = DnsBlackhole()
    try:
        monkeypatch.setattr(dns_ops, "DNS_QUERY_TIMEOUT", 0.4)
        web = SimpleNamespace(http_port=1, https_port=1)
        ctx = ctx_for(web, hole, per_check_timeout_seconds=30)  # type: ignore[arg-type]
        out, elapsed = _run(dns_ops.records, ctx, HOST)
        assert isinstance(out, OpResult), out
        # Every query timed out: "unavailable", never "no records".
        assert out.outcome == "unavailable" and out.error_code == "dns_unavailable"
        assert set(out.raw["errors"].values()) == {"timeout"}
        assert elapsed < len(dns_ops.RECORD_TYPES) * 0.4 + 1.5, elapsed
        assert hole.queries >= len(dns_ops.RECORD_TYPES)

        # A stop is honoured at the next query boundary: within one query bound.
        ctx = ctx_for(web, hole, per_check_timeout_seconds=30)  # type: ignore[arg-type]
        threading.Timer(0.2, ctx.cancel.set).start()
        out, elapsed = _run(dns_ops.records, ctx, HOST)
        assert isinstance(out, Cancelled), out
        assert elapsed < 0.2 + 0.4 + 0.5, elapsed
    finally:
        hole.stop()


def _nmap_running() -> bool:
    out = subprocess.run(
        ["pgrep", "-f", f"nmap .*{TARGET_IP}"], capture_output=True, text=True, check=False
    )
    return bool(out.stdout.strip())


def test_stop_kills_the_nmap_process_group(dns: Any) -> None:
    pit = Tarpit("silent")
    try:
        ctx = _ctx(dns, pit, per_check_timeout_seconds=120, max_connections_per_second=1)
        if shutil.which(ctx.options.nmap_path) is None:
            pytest.skip("nmap not installed")
        seen = threading.Event()

        def stop_when_running() -> None:
            for _ in range(100):
                if _nmap_running():
                    seen.set()
                    break
                time.sleep(0.05)
            ctx.cancel.set()

        threading.Thread(target=stop_when_running, daemon=True).start()
        out, elapsed = _run(tcp_ops.connect_scan, ctx, HOST)
        assert seen.is_set(), "nmap never started"
        assert isinstance(out, Cancelled), out
        assert elapsed < 10
        time.sleep(0.3)
        assert not _nmap_running(), "nmap survived the stop"
    finally:
        pit.stop()


# ---------------------------------------------------------------------------
# Runner level: the real execute() path, and the platform protocol
# ---------------------------------------------------------------------------


class Platform:
    """Fake platform: answers like the real one; ``stop_after`` progress calls -> stop."""

    def __init__(self, envelope: dict[str, Any], *, go: bool = True, stop_after: int = 0):
        self.envelope = envelope
        self.go = go
        self.stop_after = stop_after
        self.calls: list[str] = []
        self.results: dict[str, Any] | None = None
        self.progress_seen = threading.Event()

    def post(self, endpoint: str, body: Any = None) -> dict[str, Any]:
        self.calls.append(endpoint)
        if endpoint == "/tasks/claim":
            return {"task": self.envelope}
        if endpoint.endswith("/start"):
            return {"go": self.go, "status": "RUNNING" if self.go else "STOPPED"}
        if endpoint.endswith("/progress"):
            self.progress_seen.set()
            n = sum(c.endswith("/progress") for c in self.calls)
            return {"go": n <= self.stop_after}
        if endpoint.endswith("/results"):
            self.results = body
            return {}
        raise AssertionError(endpoint)


def _runner(tmp_path: Path, platform: Platform, options: RuntimeOptions) -> runner_mod.Runner:
    st = state()
    st.allowed_profiles = ["PASSIVE_RECON"]
    return runner_mod.Runner(Paths(tmp_path), st, platform, options)  # type: ignore[arg-type]


def test_runner_reports_a_confirmed_stop_of_a_real_blocked_operation(
    tmp_path: Path, dns: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Claim -> verify -> start -> dns.records (ok) -> tls handshake hangs -> the
    platform answers stop -> sockets aborted -> worker returns -> confirmed report."""
    pit = Tarpit("silent")
    try:
        monkeypatch.setattr(runner_mod, "PROGRESS_INTERVAL", 0.3)
        options = RuntimeOptions(
            environment="test",
            dns_servers=("127.0.0.1",),
            dns_port=dns.port,
            test_port_map={443: pit.port},
        )
        env = sign(
            payload(
                targets=[{"hostname": HOST}],
                allowed_networks=["10.99.0.0/24"],
                limits={**payload()["limits"], "per_check_timeout_seconds": 30},
            )
        )
        platform = Platform(env, stop_after=0)
        start = time.monotonic()
        assert _runner(tmp_path, platform, options).run_once() == "stopped"
        assert time.monotonic() - start < 0.3 + 2.0
        assert platform.results is not None
        term = platform.results["termination"]
        assert term["cancel_requested"] and term["reason"] == "stopped"
        assert term["worker_stopped"] is True and term["stop_latency_ms"] < 1500
        assert "stopped" in term["aborted_io"]
        outcomes = {
            r["operation"]: (r["outcome"], r["error_code"]) for r in platform.results["results"]
        }
        # Nothing collected around a stop is reported as complete.
        assert all(o == INCOMPLETE for o, _ in outcomes.values()), outcomes
        assert outcomes["tls.certificate"][1] == "cancelled_stopped"
        assert pit.closed_by_peer.wait(2)
    finally:
        pit.stop()


def test_stop_after_claim_means_nothing_is_executed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    executed: list[str] = []

    def record(*a: Any) -> list[OpResult]:
        executed.append("x")
        return []

    monkeypatch.setattr(runner_mod, "execute", record)
    platform = Platform(sign(payload()), go=False)
    assert _runner(tmp_path, platform, RuntimeOptions()).run_once() == "not_started"
    assert executed == [] and platform.results is None
    assert not any(c.endswith(("/progress", "/results")) for c in platform.calls)


def test_stop_arriving_together_with_completion_is_never_reported_complete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The worker finishes right as the platform says stop: the stop wins."""
    monkeypatch.setattr(runner_mod, "PROGRESS_INTERVAL", 0.05)
    platform = Platform(sign(payload()), stop_after=0)

    def finishes_on_stop(task, guard, options, cancel):  # type: ignore[no-untyped-def]
        assert platform.progress_seen.wait(5)
        return [OpResult("dns.records", HOST, SUCCESS, {"records": {"A": [TARGET_IP]}})]

    monkeypatch.setattr(runner_mod, "execute", finishes_on_stop)
    assert _runner(tmp_path, platform, RuntimeOptions()).run_once() == "stopped"
    assert platform.results is not None
    assert [r["outcome"] for r in platform.results["results"]] == [INCOMPLETE]
    assert platform.results["termination"]["worker_stopped"] is True


def test_unresponsive_worker_is_reported_and_the_process_exits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An operation that ignores cancellation: the runner does not wait forever, says
    so to the platform, and the CLI exits with 4 for a clean restart."""
    from cyberaudit_agent import cli

    monkeypatch.setattr(runner_mod, "PROGRESS_INTERVAL", 0.05)
    monkeypatch.setattr(runner_mod, "WORKER_STOP_GRACE", 0.3)
    release = threading.Event()

    def ignores_cancel(task, guard, options, cancel: CancelToken):  # type: ignore[no-untyped-def]
        cancel.results.append(OpResult("dns.records", HOST, SUCCESS, {"done": True}))
        release.wait(10)  # blocked somewhere the agent cannot reach
        return cancel.results

    monkeypatch.setattr(runner_mod, "execute", ignores_cancel)
    platform = Platform(sign(payload()), stop_after=0)
    try:
        assert _runner(tmp_path, platform, RuntimeOptions()).run_once() == "worker_unresponsive"
    finally:
        release.set()
    assert platform.results is not None
    term = platform.results["termination"]
    assert term["worker_stopped"] is False and term["stop_latency_ms"] is None
    # What finished before the stop is reported, as incomplete.
    assert [(r["operation"], r["outcome"]) for r in platform.results["results"]] == [
        ("dns.records", INCOMPLETE)
    ]
    assert cli.exit_status("worker_unresponsive") == 4
    assert cli.exit_status("revoked") == 3 and cli.exit_status("done") == 0


def test_task_deadline_cancels_a_blocked_operation(
    tmp_path: Path, dns: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No stop from the platform: the task's own deadline ends the blocked handshake."""
    pit = Tarpit("silent")
    try:
        monkeypatch.setattr(runner_mod, "PROGRESS_INTERVAL", 0.2)
        options = RuntimeOptions(
            environment="test",
            dns_servers=("127.0.0.1",),
            dns_port=dns.port,
            test_port_map={443: pit.port},
        )
        limits = {**payload()["limits"], "timeout_seconds": 2, "per_check_timeout_seconds": 30}
        env = sign(
            payload(targets=[{"hostname": HOST}], allowed_networks=["10.99.0.0/24"], limits=limits)
        )
        platform = Platform(env, stop_after=1000)
        start = time.monotonic()
        outcome = _runner(tmp_path, platform, options).run_once()
        # The bound is what matters: the blocked handshake (30 s per-call timeout) ends
        # by the 2 s task deadline. Two correct paths race at the deadline:
        # * the watchdog fires first -> task cancelled ("deadline"), all incomplete;
        # * the per-call timeout, capped at the time left, fires first -> the check is
        #   reported unavailable (never success) and the task ends normally.
        assert time.monotonic() - start < 2 + 1.5
        assert platform.results is not None
        term = platform.results["termination"]
        results = {r["operation"]: r for r in platform.results["results"]}
        assert term["worker_stopped"] is True
        if outcome == "stopped":
            assert term["reason"] == "deadline"
            assert all(r["outcome"] == INCOMPLETE for r in results.values())
        else:
            assert outcome == "completed" and not term["cancel_requested"]
            assert results["tls.certificate"]["outcome"] == "unavailable"
    finally:
        pit.stop()


def test_verified_task_limits_feed_the_deadline() -> None:
    """The deadline comes from the signed, locally re-checked limits."""
    task = verify(sign(payload()), state(), NonceStore(":memory:"))
    assert int(task.limits["timeout_seconds"]) == 120
    assert dataclasses.is_dataclass(task)
