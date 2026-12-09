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
    def __init__(self, paths: Paths, state: AgentState, api: AgentApi, options: RuntimeOptions):
        self.paths = paths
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
        return data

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
                    self.maybe_renew()
                outcome = self.run_once()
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
