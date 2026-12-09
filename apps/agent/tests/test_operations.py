"""B. Real checks against controlled local targets (10.99.0.10 loopback alias).

Nothing here contacts third-party infrastructure: DNS answers come from a local test
server, HTTP/TLS/TCP targets are local listeners on a dedicated address.
"""

from __future__ import annotations

import socket
import threading
import time
from typing import Any

import pytest

from cyberaudit_agent.config import RuntimeOptions
from cyberaudit_agent.netguard import Guard, GuardError, NetworkPolicy, Resolver
from cyberaudit_agent.operations import dns_ops, http_ops, tcp_ops, tls_ops
from cyberaudit_agent.operations.base import Cancelled, OpContext
from cyberaudit_agent.profiles import LIMITED_TCP_PORTS
from tests.targets import TARGET_IP, LocalDns, WebTarget, ensure_target_ip, listen, self_signed

reason = ensure_target_ip()
pytestmark = pytest.mark.skipif(reason is not None, reason=reason or "")
HOST = "portal.acme.example"


@pytest.fixture(scope="module")
def env():  # type: ignore[no-untyped-def]
    cert = self_signed([HOST], days=10)
    web = WebTarget(
        http_routes={"/": lambda h: (301, {"Location": f"https://{HOST}/"})},
        https_routes={
            "/": lambda h: (
                200,
                {
                    "Strict-Transport-Security": "max-age=63072000",
                    "Server": "nginx/1.18.0",
                    "Set-Cookie": "sid=SECRETVALUE; Path=/; HttpOnly\ntheme=dark; Secure; HttpOnly",
                },
            )
        },
        cert=cert,
    ).start()
    dns = LocalDns(
        {
            HOST: {
                "A": [TARGET_IP],
                "TXT": ['"v=spf1 +all"'],
                "CAA": ['0 issue "letsencrypt.org"'],
            },
            f"_dmarc.{HOST}": {"TXT": ['"v=DMARC1; p=none"']},
            "evil.acme.example": {"A": ["169.254.169.254"]},
            "loop.acme.example": {"A": [TARGET_IP]},
        }
    ).start()
    yield web, dns
    web.stop()
    dns.stop()


def ctx_for(web: WebTarget, dns: LocalDns, mode: str = "cloud", **limits: Any) -> OpContext:
    options = RuntimeOptions(
        environment="test",
        dns_servers=("127.0.0.1",),
        dns_port=dns.port,
        test_allow_cidrs=("10.99.0.0/24",),
        test_port_map={80: web.http_port, 443: web.https_port},
    )
    policy = NetworkPolicy.build(
        mode,
        allowed=["10.99.0.0/24"] if mode == "local" else [],
        test_allow=options.test_allow_cidrs if mode == "cloud" else (),
    )
    resolver = Resolver(options.dns_servers, dns.port, timeout=2)
    base = {
        "per_check_timeout_seconds": 10,
        "max_redirects": 5,
        "max_response_bytes": 65536,
        "max_connections_per_second": 20,
        "ports": list(LIMITED_TCP_PORTS),
    }
    return OpContext(
        Guard(policy, resolver),
        resolver,
        {**base, **limits},
        options,
        deadline=time.monotonic() + 120,
    )


def test_tls_certificate_and_protocols(env) -> None:  # type: ignore[no-untyped-def]
    web, dns = env
    r = tls_ops.certificate(ctx_for(web, dns), HOST)
    assert r.outcome == "success", r.raw
    assert r.raw["hostname_match"] is True and r.raw["self_signed"] is True
    assert r.raw["chain_trusted"] is False and 8 <= r.raw["days_remaining"] <= 10
    assert r.raw["ip"] == TARGET_IP and r.raw["key_type"] == "EC"
    p = tls_ops.protocols(ctx_for(web, dns), HOST)
    assert p.outcome == "success"
    assert p.raw["protocols"]["TLSv1.2"] is True and p.raw["protocols"]["TLSv1.3"] is True
    assert p.raw["protocols"]["TLSv1"] in (False, None)  # None = not offered by local OpenSSL


def test_http_headers_and_redirects(env) -> None:  # type: ignore[no-untyped-def]
    web, dns = env
    r = http_ops.headers(ctx_for(web, dns), HOST)
    assert r.outcome == "success"
    assert r.raw["headers"]["strict-transport-security"] == "max-age=63072000"
    assert {c["name"]: (c["secure"], c["httponly"]) for c in r.raw["cookies"]} == {
        "sid": (False, True),
        "theme": (True, True),
    }
    assert "SECRETVALUE" not in str(r.raw)  # cookie values are never recorded
    assert ("https", HOST, "/") in web.requests
    red = http_ops.redirects(ctx_for(web, dns), HOST)
    assert red.outcome == "success" and red.raw["https_enforced"] is True
    assert [h["status"] for h in red.raw["chain"]] == [301, 200]


def test_redirect_to_forbidden_address_is_not_followed(env) -> None:  # type: ignore[no-untyped-def]
    web, dns = env
    web.http_routes["/"] = lambda h: (
        302,
        {"Location": "http://evil.acme.example/latest/meta-data"},
    )
    try:
        r = http_ops.redirects(ctx_for(web, dns), HOST)
        assert r.raw["redirect_blocked"] == "off_target_host"
        assert all(host != "evil.acme.example" for _, host, _ in web.requests)
        # Even when the redirect stays on the authorised host name, a forbidden answer
        # is refused by the guard (fresh guard, rebinding answer).
        dns.records[HOST] = {"A": ["169.254.169.254"]}
        with pytest.raises(GuardError):
            http_ops.headers(ctx_for(web, dns), HOST)
    finally:
        dns.records[HOST] = {"A": [TARGET_IP], "TXT": ['"v=spf1 +all"'], "CAA": ['0 issue "x"']}
        web.http_routes["/"] = lambda h: (301, {"Location": f"https://{HOST}/"})


@pytest.mark.parametrize(
    "location",
    [
        "http://169.254.169.254/latest/meta-data/",  # cloud metadata
        "http://127.0.0.1:8080/admin",  # loopback
        "http://[::1]/",  # IPv6 loopback
        "http://10.99.0.11/",  # private address next to the target
        "http://169.254.0.1/",  # link-local
        "//evil.acme.example/",  # scheme-relative to another host
    ],
)
def test_redirects_to_internal_addresses_are_not_followed(env, location: str) -> None:  # type: ignore[no-untyped-def]
    web, dns = env
    web.http_routes["/"] = lambda h: (302, {"Location": location})
    before = len(web.requests)
    try:
        r = http_ops.redirects(ctx_for(web, dns), HOST)
    finally:
        web.http_routes["/"] = lambda h: (301, {"Location": f"https://{HOST}/"})
    assert r.raw["redirect_blocked"] == "off_target_host", r.raw
    # Only the first request reached the (authorised) target; nothing else was contacted.
    assert len(web.requests) - before == 1


def test_redirect_loop_is_bounded(env) -> None:  # type: ignore[no-untyped-def]
    web, dns = env
    web.http_routes["/"] = lambda h: (302, {"Location": f"http://{HOST}/"})
    try:
        r = http_ops.redirects(ctx_for(web, dns, max_redirects=3), HOST)
        assert r.outcome == "incomplete" and r.raw["redirect_blocked"] == "too_many_redirects"
        assert len(r.raw["chain"]) == 4
    finally:
        web.http_routes["/"] = lambda h: (301, {"Location": f"https://{HOST}/"})


def test_dns_operations(env) -> None:  # type: ignore[no-untyped-def]
    web, dns = env
    r = dns_ops.records(ctx_for(web, dns), HOST)
    assert r.outcome == "success" and r.raw["records"]["A"] == [TARGET_IP]
    s = dns_ops.security(ctx_for(web, dns), HOST)
    assert s.outcome == "success"
    assert s.raw["spf"]["all"] == "+all" and s.raw["dmarc"]["policy"] == "none"
    assert s.raw["caa"]["present"] is True and s.raw["dnssec"]["signed"] is False


def test_unreachable_target_and_timeout(env) -> None:  # type: ignore[no-untyped-def]
    web, dns = env
    dns.records["down.acme.example"] = {"A": ["10.99.0.10"]}
    ctx = ctx_for(web, dns)
    ctx.options.test_port_map[443] = 1  # nothing listens there
    r = tls_ops.certificate(ctx, "down.acme.example")
    ctx.options.test_port_map[443] = web.https_port
    assert r.outcome == "unavailable"
    late = ctx_for(web, dns)
    late.deadline = time.monotonic() - 1
    with pytest.raises(Cancelled):
        tls_ops.certificate(late, HOST)


def test_nmap_connect_scan_on_profile_ports(env) -> None:  # type: ignore[no-untyped-def]
    web, dns = env
    socks = [listen(TARGET_IP, 8080), listen(TARGET_IP, 9200)]
    try:
        r = tcp_ops.connect_scan(ctx_for(web, dns, per_check_timeout_seconds=60), HOST)
        # Ground truth from a direct TCP connect (the host may run its own services,
        # e.g. sshd on 22 on CI runners).
        expected = {}
        for port in LIMITED_TCP_PORTS:
            with socket.socket() as probe:
                probe.settimeout(2)
                expected[port] = "open" if probe.connect_ex((TARGET_IP, port)) == 0 else "closed"
    finally:
        for s in socks:
            s.close()
    if r.error_code == "nmap_not_installed":
        pytest.skip("nmap not installed")
    assert r.outcome == "success", r.raw
    states = {p["port"]: p["state"] for p in r.raw["ports"]}
    assert states[8080] == "open" and states[9200] == "open"
    assert "closed" in states.values()
    assert states == expected
    assert set(states) == set(LIMITED_TCP_PORTS) and r.scanner_name == "nmap"


def test_cancellation_kills_nmap(env) -> None:  # type: ignore[no-untyped-def]
    web, dns = env
    ctx = ctx_for(web, dns, per_check_timeout_seconds=60)
    threading.Timer(0.3, ctx.cancel.set).start()
    ctx.limits["max_connections_per_second"] = 1  # slow enough to be interrupted
    start = time.monotonic()
    with pytest.raises(Cancelled):
        tcp_ops.connect_scan(ctx, HOST)
    assert time.monotonic() - start < 10
