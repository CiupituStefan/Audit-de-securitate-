"""discovery.sweep — local agent only: TCP connect probes on a few common ports across
an approved, small IPv4 range. Every address goes through the guard (authorised
networks, exclusions, never loopback / link-local / metadata). Rate limited."""

from __future__ import annotations

import errno
import ipaddress
import socket
import time
from typing import Any

from cyberaudit_agent.netguard import GuardError
from cyberaudit_agent.operations.base import INCOMPLETE, SUCCESS, Cancelled, OpContext, OpResult


def _probe(ctx: OpContext, ip: str, port: int, timeout: float) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        with ctx.scope.track_socket(s):  # aborted by the watchdog on stop/deadline
            code = s.connect_ex((ip, port))
    except OSError:
        return "filtered"
    finally:
        s.close()
    if code == 0:
        return "open"
    if code == errno.ECONNREFUSED:
        return "closed"  # the host answered: it exists
    return "filtered"


def sweep(ctx: OpContext, cidr: str) -> OpResult:
    network = ipaddress.ip_network(cidr, strict=True)
    if network.version != 4 or network.num_addresses > int(ctx.limits.get("max_hosts", 256)):
        raise GuardError("network_too_large")
    ports = [int(p) for p in ctx.limits.get("ports") or []]
    rate = max(1, int(ctx.limits.get("max_connections_per_second", 10)))
    interval = 1.0 / rate
    hosts: list[dict[str, Any]] = []
    skipped: list[str] = []
    scanned = 0
    hosts_iter = network.hosts() if network.num_addresses > 2 else iter(network)
    try:
        for addr in hosts_iter:
            try:
                ctx.guard.policy.check(addr)
            except GuardError:
                skipped.append(str(addr))
                continue
            open_ports: list[int] = []
            alive = False
            for port in ports:
                ctx.check()
                state = _probe(ctx, str(addr), ctx.port(port), ctx.timeout(2.0))
                ctx.check()  # a probe aborted by a stop is not recorded as "filtered"
                if state == "open":
                    open_ports.append(port)
                alive = alive or state in ("open", "closed")
                time.sleep(interval)
            scanned += 1
            if alive:
                hosts.append({"ip": str(addr), "open_ports": open_ports})
    except Cancelled:
        raw = {"cidr": cidr, "hosts": hosts, "skipped": skipped[:300], "scanned": scanned}
        return OpResult("discovery.sweep", cidr, INCOMPLETE, raw, error_code="interrupted")
    raw = {
        "cidr": cidr,
        "ports": ports,
        "hosts": hosts,
        "skipped": skipped[:300],
        "scanned": scanned,
    }
    return OpResult("discovery.sweep", cidr, SUCCESS, raw)
