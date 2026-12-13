"""Executor main loop: heartbeat, claim, verify, go/no-go, execute, report.

Stop handling: while operations run in a worker thread, the main thread reports
progress every few seconds; as soon as the platform answers ``go=false`` (emergency
stop, revocation, authorization no longer valid...) or cannot be reached, the task is
cancelled: the cancel token is set, every registered socket is shut down and every
registered process group killed (see ``operations.base``), and the runner waits at most
``WORKER_STOP_GRACE`` seconds for the worker. Partial results are reported with a
``termination`` record saying whether the worker really stopped; the platform stores
them as incomplete. If the worker did not stop, ``run_once`` returns
``worker_unresponsive`` and the CLI exits (status 4) so that the service manager
restarts a clean process: a thread cannot be killed from inside Python.
A heartbeat with ``stop_all`` halts work too. Nothing restarts by itself.
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography import x509

from cyberaudit_agent import __version__
from cyberaudit_agent.client import AgentApi, ApiError, generate_key, key_pem, make_csr
from cyberaudit_agent.config import AgentState, Paths, RuntimeOptions
from cyberaudit_agent.envelope import NonceStore, Task, TaskRejected, canonical_json, verify
from cyberaudit_agent.logship import LogSpool, ship
from cyberaudit_agent.netguard import Guard, GuardError, NetworkPolicy, Resolver
from cyberaudit_agent.operations import REGISTRY
from cyberaudit_agent.operations.base import (
    FAILED,
    INCOMPLETE,
    SUCCESS,
    Cancelled,
    CancelToken,
    OpContext,
    OperationTimeout,
    OpResult,
    Watchdog,
)

log = logging.getLogger("cyberaudit.agent")
PROGRESS_INTERVAL = 3.0
# How long the runner waits for the worker after cancelling it before giving up on it.
WORKER_STOP_GRACE = 10.0


def build_guard(state: AgentState, task: Task, options: RuntimeOptions) -> Guard:
    p = task.payload
    policy = NetworkPolicy.build(
        state.mode,
        allowed=p.get("allowed_networks") or [],
        excluded=p.get("excluded_networks") or [],
        test_allow=options.test_allow_cidrs if options.environment == "test" else (),
    )
    return Guard(policy, Resolver(options.dns_servers, options.dns_port))


def _targets(task: Task) -> list[str]:
    """Targets come only from the signed payload, never from anywhere else."""
    if task.payload.get("network"):
        return [str(task.payload["network"]["cidr"])]
    out = []
    excluded_names = {h.lower() for h in task.payload.get("excluded_hostnames") or []}
    for t in task.payload.get("targets") or []:
        host = t.get("hostname") or t.get("ip")
        if host and host.lower() not in excluded_names:
            out.append(str(host))
    return out


def _interrupted(r: OpResult, reason: str) -> OpResult:
    """A result finished while (or after) the task was cancelled is never complete."""
    if r.outcome != INCOMPLETE or not (r.error_code or "").startswith("cancelled_"):
        r.outcome = INCOMPLETE
        r.error_code = f"cancelled_{reason}"
    return r


def execute(
    task: Task, guard: Guard, options: RuntimeOptions, cancel: threading.Event
) -> list[OpResult]:
    """Run the profile's operations on the task's targets.

    ``cancel`` may be a plain event (tests) or a ``CancelToken``: with a token the
    socket/process registry is shared with the runner and every result is appended to
    ``cancel.results`` as soon as it exists.
    """
    limits = task.limits
    ctx = OpContext(
        guard=guard,
        resolver=guard.resolver,
        limits=limits,
        options=options,
        cancel=cancel,
        deadline=time.monotonic() + int(limits["timeout_seconds"]),
        payload=task.payload,
    )
    results: list[OpResult] = cancel.results if isinstance(cancel, CancelToken) else []
    if isinstance(cancel, CancelToken):
        ctx.scope = cancel.scope
    with Watchdog(ctx):
        _run_operations(task, ctx, results)
    return results


def _run_operations(task: Task, ctx: OpContext, results: list[OpResult]) -> None:
    for target in _targets(task):
        for op_name in task.profile.operations:
            func = REGISTRY.get(op_name)
            if func is None:
                results.append(
                    OpResult(op_name, target, "unavailable", {}, error_code="operation_disabled")
                )
                continue
            try:
                ctx.check()  # before: stop / task deadline
                ctx.begin_operation(op_name)
                out = func(ctx, target)
                batch = out if isinstance(out, list) else [out]
                if ctx.cancel.is_set():  # after: stopped while it ran
                    results.extend(_interrupted(r, ctx.reason()) for r in batch)
                    return
                if ctx.op_timed_out:  # its sockets were aborted by the watchdog
                    for r in batch:
                        if r.outcome == SUCCESS:
                            r.outcome = INCOMPLETE
                        r.error_code = "operation_timeout"
                results.extend(batch)
            except GuardError as exc:
                # Refused by the network policy: recorded, never attempted.
                results.append(
                    OpResult(
                        op_name, target, FAILED, {"refused": str(exc)}, error_code=f"guard_{exc}"
                    )
                )
            except OperationTimeout:
                results.append(
                    OpResult(op_name, target, INCOMPLETE, {}, error_code="operation_timeout")
                )
            except Cancelled as exc:
                results.append(
                    OpResult(op_name, target, INCOMPLETE, {}, error_code=f"cancelled_{exc}")
                )
                return
            except Exception as exc:  # an operation bug must not crash the agent
                if ctx.cancel.is_set():  # aborted I/O surfacing as an unexpected error
                    results.append(
                        OpResult(
                            op_name, target, INCOMPLETE, {}, error_code=f"cancelled_{ctx.reason()}"
                        )
                    )
                    return
                log.exception("operation %s failed", op_name)
                results.append(
                    OpResult(
                        op_name,
                        target,
                        "unknown",
                        {"error": type(exc).__name__},
                        error_code="operation_error",
                    )
                )
            finally:
                ctx.end_operation()


def result_payload(results: list[OpResult]) -> list[dict[str, Any]]:
    out = []
    for r in results:
        d = asdict(r)
        d["raw_sha256"] = hashlib.sha256(canonical_json(r.raw)).hexdigest()
        out.append(d)
    return out


def write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def certificate_due(cert_path: Path, now: datetime | None = None) -> bool:
    """True once less than a third of the certificate's lifetime remains."""
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    now = now or datetime.now(UTC)
    return end - now < (end - start) / 3


class Runner:
    def __init__(
        self,
        paths: Paths,
        state: AgentState,
        api: AgentApi,
        options: RuntimeOptions,
        spool: LogSpool | None = None,
    ):
        self.paths = paths
        # Sprint 06.4 (R10): only when the operator enabled forwarding locally.
        self.spool = spool if options.log_forwarding else None
        self.state = state
        self.api = api
        self.options = options
        self.nonces = NonceStore(paths.nonces)
        self.stop_all = False
        self._loaded_cert = paths.cert.read_bytes() if paths.cert.exists() else b""

    def heartbeat(self) -> dict[str, Any]:
        import platform
        import socket

        data: dict[str, Any] = self.api.post(
            "/heartbeat",
            {
                "version": __version__,
                "hostname": socket.gethostname()[:253],
                "os_info": platform.platform()[:120],
            },
        )
        self.stop_all = bool(data.get("stop_all"))
        # Pinned keys only ever change through the authenticated channel.
        if data.get("task_signing_keys"):
            self.state.task_signing_keys = dict(data["task_signing_keys"])
        self.state.allowed_profiles = list(data.get("allowed_profiles") or [])
        self.state.save(self.paths.state_dir)
        if self.spool is not None:
            allowed = bool(data.get("log_forwarding"))
            if allowed != self.spool.active:
                self.spool.set_active(allowed)
                log.info("log forwarding %s by the platform", "accepted" if allowed else "refused")
        return data

    def forward_logs(self) -> str | None:
        if self.spool is None or not self.spool.active:
            return None
        return ship(self.api, self.spool)

    def renew_certificate(self) -> None:
        """Replace the agent key and certificate through the authenticated channel.

        A new key pair is generated locally (the private key never leaves this
        machine); the request is signed with the current identity. The platform stops
        accepting the previous certificate as soon as it issues the new one, so the new
        files are written before the old ones are replaced.
        """
        key = generate_key()
        new_key = self.paths.key.with_suffix(".key.new")
        new_cert = self.paths.cert.with_suffix(".crt.new")
        write_private(new_key, key_pem(key))
        data = self.api.post("/certificate/renew", {"csr_pem": make_csr(key)})
        write_private(new_cert, data["certificate_pem"].encode())
        new_key.replace(self.paths.key)
        new_cert.replace(self.paths.cert)
        self.state.certificate_not_after = data.get("certificate_not_after")
        self.state.save(self.paths.state_dir)
        self._reload_identity()
        log.info("certificate renewed (valid until %s)", self.state.certificate_not_after)

    def _reload_identity(self) -> None:
        self.api = AgentApi(
            self.state.server_url,
            cert_file=str(self.paths.cert),
            key_file=str(self.paths.key),
            server_ca_file=self.state.server_ca_file,
        )
        self._loaded_cert = self.paths.cert.read_bytes()

    def identity_changed_on_disk(self) -> bool:
        """True when another process (``cyberaudit-agent renew``) replaced the certificate."""
        try:
            return self.paths.cert.read_bytes() != self._loaded_cert
        except OSError:
            return False

    def maybe_renew(self) -> bool:
        if not certificate_due(self.paths.cert):
            return False
        self.renew_certificate()
        return True

    def run_once(self) -> str:
        """Claim and process at most one task. Returns what happened (for logs/tests)."""
        if self.stop_all:
            return "stop_all"
        envelope = self.api.post("/tasks/claim").get("task")
        if envelope is None:
            return "idle"
        try:
            task = verify(envelope, self.state, self.nonces)
        except TaskRejected as exc:
            # Not executed; the platform lease expires and the task is re-signed/expired.
            log.warning("task rejected: %s", exc)
            return f"rejected:{exc}"
        log.info("task %s profile %s received", task.task_id, task.profile.key)
        decision = self.api.post(
            f"/tasks/{task.task_id}/start", {"execution_id": task.execution_id}
        )
        if not decision.get("go"):
            log.warning("task %s not started: %s", task.task_id, decision.get("status"))
            return "not_started"
        guard = build_guard(self.state, task, self.options)
        cancel = CancelToken()
        returned: list[OpResult] = []
        worker = threading.Thread(
            target=lambda: returned.extend(execute(task, guard, self.options, cancel)),
            name=f"task-{task.task_id}",
            daemon=True,
        )
        deadline = time.monotonic() + int(task.limits["timeout_seconds"])
        worker.start()
        while worker.is_alive():
            worker.join(PROGRESS_INTERVAL)
            if not worker.is_alive():
                break
            reason = cancel.reason if cancel.is_set() else None  # e.g. deadline (watchdog)
            if reason is None and time.monotonic() > deadline + WORKER_STOP_GRACE:
                reason = "deadline"  # the watchdog should have fired: enforce it here
            if reason is None:
                try:
                    d = self.api.post(
                        f"/tasks/{task.task_id}/progress",
                        {"execution_id": task.execution_id, "progress": 50},
                    )
                    if not d.get("go"):
                        reason = "stopped"
                except (ApiError, OSError):
                    reason = "platform_unreachable"  # cannot confirm -> stop safely
            if reason is not None:
                cancel.cancel(reason)
                worker.join(WORKER_STOP_GRACE)
                break
        worker_stopped = not worker.is_alive()
        # A worker that returned gives its own list; one that did not leaves what it
        # finished so far in the token (never the operation still in progress).
        results = list(returned) if worker_stopped and returned else list(cancel.results)
        if cancel.is_set():
            results = [_interrupted(r, cancel.reason or "stopped") for r in results]
        termination = {
            "cancel_requested": cancel.is_set(),
            "reason": cancel.reason,
            "worker_stopped": worker_stopped,
            "stop_latency_ms": (
                int((time.monotonic() - cancel.requested_at) * 1000)
                if cancel.requested_at is not None and worker_stopped
                else None
            ),
            "aborted_io": sorted(set(cancel.scope.aborts)),
        }
        self.api.post(
            f"/tasks/{task.task_id}/results",
            {
                "execution_id": task.execution_id,
                "results": result_payload(results),
                "termination": termination,
            },
        )
        if not worker_stopped:
            log.error(
                "task %s: worker did not stop within %.0fs after cancellation (%s); "
                "exiting so the service manager restarts a clean process",
                task.task_id,
                WORKER_STOP_GRACE,
                cancel.reason,
            )
            return "worker_unresponsive"
        log.info(
            "task %s finished (%d results, cancelled=%s, reason=%s)",
            task.task_id,
            len(results),
            cancel.is_set(),
            cancel.reason,
        )
        return "stopped" if cancel.is_set() else "completed"

    def loop(self, max_iterations: int | None = None) -> str:
        """Pull loop. Returns "revoked" when the platform refuses the identity."""
        last_hb = 0.0
        n = 0
        while max_iterations is None or n < max_iterations:
            n += 1
            try:
                if time.monotonic() - last_hb >= self.state.heartbeat_seconds:
                    self.heartbeat()
                    last_hb = time.monotonic()
                    self.maybe_renew()
                    self.forward_logs()
                outcome = self.run_once()
                if outcome == "worker_unresponsive":
                    return outcome
            except ApiError as exc:
                log.error("platform refused the request: %s", exc)
                if exc.status == 401:
                    if self.identity_changed_on_disk():
                        # Renewed by `cyberaudit-agent renew` while running: the platform
                        # already refuses the old serial. Reload and continue.
                        log.warning("certificate replaced on disk: reloading identity")
                        persisted = AgentState.load(self.paths.state_dir)
                        self.state.certificate_not_after = persisted.certificate_not_after
                        self._reload_identity()
                        continue
                    log.error("identity refused (revoked or certificate expired): exiting")
                    return "revoked"
                outcome = "error"
            except OSError as exc:
                log.error("platform unreachable: %s", type(exc).__name__)
                outcome = "error"
            if outcome in ("idle", "error", "stop_all"):
                time.sleep(5 if outcome == "idle" else 15)
        return "done"


def state_paths(state_dir: str) -> Paths:
    return Paths(Path(state_dir))
