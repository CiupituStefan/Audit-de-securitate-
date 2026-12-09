"""B. SSRF / DNS rebinding protection (no external network: local test DNS only)."""

from __future__ import annotations

import ipaddress

import pytest

from cyberaudit_agent.netguard import Guard, GuardError, NetworkPolicy, Resolver
from tests.targets import LocalDns

ip = ipaddress.ip_address


@pytest.mark.parametrize(
    "addr",
    [
        "127.0.0.1",
        "10.1.2.3",
        "192.168.1.1",
        "172.16.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "169.254.10.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fd00:ec2::254",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "2002:a9fe:a9fe::1",
        "240.0.0.1",
    ],
)
def test_cloud_mode_refuses_non_public_addresses(addr: str) -> None:
    with pytest.raises(GuardError):
        NetworkPolicy.build("cloud").check(ip(addr))


def test_cloud_mode_accepts_global_addresses() -> None:
    NetworkPolicy.build("cloud").check(ip("8.8.8.8"))  # policy check only, no traffic
    NetworkPolicy.build("cloud").check(ip("2001:4860:4860::8888"))


def test_local_mode_only_authorised_networks_never_metadata_or_loopback() -> None:
    p = NetworkPolicy.build(
        "local", allowed=["10.0.0.0/24", "169.254.0.0/16", "127.0.0.0/8"], excluded=["10.0.0.99/32"]
    )
    p.check(ip("10.0.0.10"))
    for bad, reason in [
        ("10.0.1.1", "address_not_authorised"),
        ("10.0.0.99", "address_excluded"),
        ("169.254.169.254", "address_forbidden"),
        ("127.0.0.1", "address_forbidden"),
        ("8.8.8.8", "address_not_authorised"),
    ]:
        with pytest.raises(GuardError, match=reason):
            p.check(ip(bad))


def test_test_allow_list_never_allows_metadata() -> None:
    p = NetworkPolicy.build("cloud", test_allow=["169.254.0.0/16", "10.99.0.0/24"])
    p.check(ip("10.99.0.10"))
    with pytest.raises(GuardError):
        p.check(ip("169.254.169.254"))


@pytest.fixture
def dns_server():  # type: ignore[no-untyped-def]
    server = LocalDns(
        {
            "public.test": {"A": ["10.99.0.10"]},
            "private.test": {"A": ["10.0.0.5"]},
            "loop.test": {"A": ["127.0.0.1"]},
            "meta.test": {"A": ["169.254.169.254"]},
            "mixed.test": {"A": ["10.99.0.10", "127.0.0.1"]},
            "v6meta.test": {"AAAA": ["fd00:ec2::254"]},
        }
    ).start()
    yield server
    server.stop()


def guard(server: LocalDns, mode: str = "cloud", **kw) -> Guard:  # type: ignore[no-untyped-def]
    policy = NetworkPolicy.build(mode, test_allow=["10.99.0.0/24"] if mode == "cloud" else (), **kw)
    return Guard(policy, Resolver(("127.0.0.1",), server.port, timeout=2))


def test_resolution_is_validated_and_pinned(dns_server: LocalDns) -> None:
    g = guard(dns_server)
    assert str(g.resolve("public.test")) == "10.99.0.10"
    # DNS rebinding: a later answer pointing elsewhere is never used for this task.
    dns_server.records["public.test"] = {"A": ["127.0.0.1"]}
    assert str(g.resolve("public.test")) == "10.99.0.10"
    assert dns_server.queries.count(("public.test", "A")) == 1


@pytest.mark.parametrize(
    "name", ["private.test", "loop.test", "meta.test", "mixed.test", "v6meta.test"]
)
def test_authorised_name_resolving_to_forbidden_address_is_refused(
    dns_server: LocalDns, name: str
) -> None:
    with pytest.raises(GuardError):
        guard(dns_server).resolve(name)


def test_invalid_dns_and_literal_addresses(dns_server: LocalDns) -> None:
    with pytest.raises(GuardError, match="dns_no_address"):
        guard(dns_server).resolve("nxdomain.test")
    with pytest.raises(GuardError):
        guard(dns_server).resolve("169.254.169.254")
    with pytest.raises(GuardError):
        guard(dns_server).resolve("[::1]")


def test_dns_timeout_is_a_failure_not_a_bypass() -> None:
    dead = LocalDns({})
    dead.sock.close()  # nothing answers on this port
    g = Guard(NetworkPolicy.build("cloud"), Resolver(("127.0.0.1",), dead.port, timeout=1))
    with pytest.raises(GuardError, match="dns_failure"):
        g.resolve("anything.test")
