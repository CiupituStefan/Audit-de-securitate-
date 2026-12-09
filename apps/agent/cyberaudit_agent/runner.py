"""Executor main loop: heartbeat, claim, verify, go/no-go, execute, report.

Stop handling: while operations run in a worker thread, the main thread reports
progress every few seconds; as soon as the platform answers ``go=false`` (emergency
stop, revocation, authorization no longer valid...) the cancel event is set, running
subprocesses are killed and partial results are reported (the platform stores them as
incomplete). A heartbeat with ``stop_all`` halts work too. Nothing restarts by itself.
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from cyberaudit_agent import __version__
from cyberaudit_agent.client import AgentApi, ApiError
from cyberaudit_agent.config import AgentState, Paths, RuntimeOptions
from cyberaudit_agent.envelope import NonceStore, Task, TaskRejected, canonical_json, verify
from cyberaudit_agent.netguard import Guard, GuardError, NetworkPolicy, Resolver
from cyberaudit_agent.operations import REGISTRY
from cyberaudit_agent.operations.base import FAILED, INCOMPLETE, Cancelled, OpContext, OpResult

log = logging.getLogger("cyberaudit.agent")
PROGRESS_INTERVAL = 3.0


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


def execute(
    task: Task, guard: Guard, options: RuntimeOptions, cancel: threading.Event
) -> list[OpResult]:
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
    results: list[OpResult] = []
    for target in _targets(task):
        for op_name in task.profile.operations:
            func = REGISTRY.get(op_name)
            if func is None:
                results.append(
                    OpResult(op_name, target, "unavailable", {}, error_code="operation_disabled")
                )
                continue
            try:
                ctx.check()
                results.append(func(ctx, target))
            except GuardError as exc:
                # Refused by the network policy: recorded, never attempted.
                results.append(
                    OpResult(
                        op_name, target, FAILED, {"refused": str(exc)}, error_code=f"guard_{exc}"
                    )
                )
            except Cancelled as exc:
                results.append(
                    OpResult(op_name, target, INCOMPLETE, {}, error_code=f"cancelled_{exc}")
                )
                return results
            except Exception as exc:  # an operation bug must not crash the agent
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
    return results


def result_payload(results: list[OpResult]) -> list[dict[str, Any]]:
    out = []
    for r in results:
        d = asdict(r)
        d["raw_sha256"] = hashlib.sha256(canonical_json(r.raw)).hexdigest()
        out.append(d)
    return out


class Runner:
    def __init__(self, paths: Paths, state: AgentState, api: AgentApi, options: RuntimeOptions):
        self.paths = paths
        self.state = state
        self.api = api
        self.options = options
        self.nonces = NonceStore(paths.nonces)
        self.stop_all = False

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
        return data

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
        cancel = threading.Event()
        results: list[OpResult] = []
        worker = threading.Thread(
            target=lambda: results.extend(execute(task, guard, self.options, cancel)), daemon=True
        )
        worker.start()
        stopped = False
        while worker.is_alive():
            worker.join(PROGRESS_INTERVAL)
            if not worker.is_alive():
                break
            try:
                d = self.api.post(
                    f"/tasks/{task.task_id}/progress",
                    {"execution_id": task.execution_id, "progress": 50},
                )
            except (ApiError, OSError):
                d = {"go": False}  # cannot confirm authorization -> stop safely
            if not d.get("go"):
                cancel.set()
                stopped = True
                worker.join(30)
        self.api.post(
            f"/tasks/{task.task_id}/results",
            {"execution_id": task.execution_id, "results": result_payload(results)},
        )
        log.info("task %s finished (%d results, stopped=%s)", task.task_id, len(results), stopped)
        return "stopped" if stopped else "completed"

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
                outcome = self.run_once()
            except ApiError as exc:
                log.error("platform refused the request: %s", exc)
                if exc.status == 401:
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
