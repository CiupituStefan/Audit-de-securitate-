"""tcp.connect via Nmap — TCP connect scan of the profile's fixed port list only.

The command line is built here from constants and the verified task; nothing from the
platform or the user is passed through. Fixed options:

    nmap -sT -Pn -n --max-retries 1 --host-timeout <s>s --max-rate <r>
         -p <profile ports> -oX - <single validated IP address>

No UDP, no NSE scripts, no version or OS detection, no host names (the guard resolves
and validates the address first, so Nmap never resolves anything itself).
"""

from __future__ import annotations

import contextlib
import ipaddress
import os
import shutil
import signal
import subprocess
import time
import xml.etree.ElementTree as ET  # output of a local trusted process
from typing import Any

from cyberaudit_agent.operations.base import (
    INCOMPLETE,
    SUCCESS,
    UNAVAILABLE,
    Cancelled,
    OpContext,
    OpResult,
)
from cyberaudit_agent.profiles import LIMITED_TCP_PORTS

FORBIDDEN_FLAGS = ("-sU", "-sV", "-O", "-A", "--script", "-sC", "-iL", "-iR")


def build_command(nmap: str, ip: str, ports: list[int], timeout: int, rate: int) -> list[str]:
    addr = ipaddress.ip_address(ip)  # raises on anything that is not a literal address
    if not ports or not set(ports) <= set(LIMITED_TCP_PORTS):
        raise ValueError("ports_not_in_profile")
    cmd = [
        nmap,
        "-sT",
        "-Pn",
        "-n",
        "--max-retries",
        "1",
        "--host-timeout",
        f"{max(5, min(timeout, 600))}s",
        "--max-rate",
        str(max(1, min(rate, 50))),
        "-p",
        ",".join(str(p) for p in sorted(set(ports))),
        "-oX",
        "-",
    ]
    if addr.version == 6:
        cmd.append("-6")
    cmd.append(str(addr))
    assert not any(f in cmd for f in FORBIDDEN_FLAGS)
    return cmd


def nmap_version(nmap: str) -> str:
    try:
        out = subprocess.run(  # noqa: S603 - fixed argument list
            [nmap, "--version"], capture_output=True, text=True, timeout=10, check=False
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    first = out.splitlines()[0] if out else ""
    return first.replace("Nmap version", "").split("(")[0].strip()[:40] or "unknown"


def parse(xml_text: str) -> list[dict[str, Any]]:
    root = ET.fromstring(xml_text)  # noqa: S314
    ports = []
    for port in root.iter("port"):
        state = port.find("state")
        service = port.find("service")
        ports.append(
            {
                "port": int(port.get("portid", "0")),
                "protocol": port.get("protocol"),
                "state": state.get("state") if state is not None else "unknown",
                # Name from Nmap's port table only (no version detection).
                "service": service.get("name") if service is not None else None,
            }
        )
    return ports


def _kill(proc: subprocess.Popen[str]) -> None:
    with contextlib.suppress(OSError):
        os.killpg(proc.pid, signal.SIGKILL)
    with contextlib.suppress(OSError):
        proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired, OSError, ValueError):
        proc.communicate(timeout=5)


def connect_scan(ctx: OpContext, host: str) -> OpResult:
    ctx.check()
    nmap = shutil.which(ctx.options.nmap_path)
    if nmap is None:
        return OpResult(
            "tcp.connect",
            host,
            UNAVAILABLE,
            {"host": host},
            scanner_name="nmap",
            scanner_version="missing",
            error_code="nmap_not_installed",
        )
    ip = str(ctx.guard.resolve(host))
    ports = [int(p) for p in ctx.limits.get("ports") or []]
    timeout = int(ctx.limits.get("per_check_timeout_seconds", 120))
    cmd = build_command(nmap, ip, ports, timeout, int(ctx.limits["max_connections_per_second"]))
    version = nmap_version(nmap)
    ctx.check()
    # Own session/process group: a stop kills Nmap and anything it may have spawned.
    proc = subprocess.Popen(  # noqa: S603 - argument list built internally
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True
    )
    started = time.monotonic()
    try:
        with ctx.scope.track_process(proc):  # the watchdog kills it on stop / task deadline
            while True:
                try:
                    out, err = proc.communicate(timeout=0.2)
                    break
                except subprocess.TimeoutExpired:
                    pass
                if ctx.cancel.is_set() or time.monotonic() - started > timeout + 30:
                    _kill(proc)
                    stopped = ctx.cancel.is_set()
                    raise Cancelled(ctx.reason() if stopped else "deadline")
        if ctx.cancel.is_set():  # killed by the watchdog: whatever was printed is partial
            raise Cancelled(ctx.reason())
    finally:
        if proc.poll() is None:
            _kill(proc)
    raw: dict[str, Any] = {
        "host": host,
        "ip": ip,
        "scan_type": "tcp_connect",
        "requested_ports": sorted(set(ports)),
    }
    if proc.returncode != 0:
        raw["stderr"] = err[-300:]
        return OpResult(
            "tcp.connect",
            host,
            UNAVAILABLE,
            raw,
            scanner_name="nmap",
            scanner_version=version,
            error_code="nmap_failed",
        )
    try:
        raw["ports"] = parse(out)
    except ET.ParseError:
        return OpResult(
            "tcp.connect",
            host,
            INCOMPLETE,
            raw,
            scanner_name="nmap",
            scanner_version=version,
            error_code="nmap_output_invalid",
        )
    complete = len(raw["ports"]) == len(raw["requested_ports"])
    return OpResult(
        "tcp.connect",
        host,
        SUCCESS if complete else INCOMPLETE,
        raw,
        scanner_name="nmap",
        scanner_version=version,
        error_code=None if complete else "host_timeout",
    )
