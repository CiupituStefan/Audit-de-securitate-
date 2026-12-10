"""Network guard: SSRF and DNS-rebinding protection for every outbound connection.

Rules (enforced here, on the executor, regardless of what the platform validated):

* a host name is resolved **once** by the guard; every resolved address is checked and
  the connection is made to that exact, validated address (the name is only used for
  SNI / Host), so a second, different DNS answer can never be used (DNS rebinding);
* if *any* address of a name is forbidden the whole name is refused;
* always forbidden: loopback, link-local, multicast, unspecified, reserved, cloud
  metadata (169.254.169.254, fd00:ec2::254), IPv4-mapped/6to4 forms of those;
* cloud mode: only globally routable addresses (private, CGNAT, ULA refused);
* local mode: only addresses inside the networks authorised by the signed task, and
  never inside its excluded networks;
* redirects are followed by the HTTP operations through this guard, hop by hop.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable
from dataclasses import dataclass, field

import dns.exception
import dns.resolver

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

METADATA: frozenset[IPAddress] = frozenset(
    {ipaddress.ip_address("169.254.169.254"), ipaddress.ip_address("fd00:ec2::254")}
)
CGNAT = ipaddress.ip_network("100.64.0.0/10")


class GuardError(Exception):
    """Target refused by the network policy (message = reason code)."""


def _unwrap(addr: IPAddress) -> IPAddress:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
        if addr.sixtofour is not None:
            return addr.sixtofour
    return addr


def always_forbidden(addr: IPAddress) -> bool:
    a = _unwrap(addr)
    return (
        addr in METADATA
        or a in METADATA
        or a.is_loopback
        or a.is_link_local
        or a.is_multicast
        or a.is_unspecified
        or a.is_reserved
    )


def _nets(entries: Iterable[str]) -> list[IPNetwork]:
    out: list[IPNetwork] = []
    for e in entries:
        try:
            out.append(ipaddress.ip_network(e, strict=False))
        except ValueError:
            continue
    return out


def _in(addr: IPAddress, nets: list[IPNetwork]) -> bool:
    return any(addr.version == n.version and addr in n for n in nets)


@dataclass
class NetworkPolicy:
    mode: str  # "cloud" | "local"
    allowed_networks: list[IPNetwork] = field(default_factory=list)
    excluded_networks: list[IPNetwork] = field(default_factory=list)
    test_allow: list[IPNetwork] = field(default_factory=list)

    @classmethod
    def build(
        cls,
        mode: str,
        allowed: Iterable[str] = (),
        excluded: Iterable[str] = (),
        test_allow: Iterable[str] = (),
    ) -> NetworkPolicy:
        if mode not in ("cloud", "local"):
            raise GuardError("mode_invalid")
        return cls(mode, _nets(allowed), _nets(excluded), _nets(test_allow))

    def check(self, addr: IPAddress) -> None:
        a = _unwrap(addr)
        if _in(a, self.excluded_networks):
            raise GuardError("address_excluded")
        if self.mode == "cloud" and _in(a, self.test_allow):
            # Explicit test environments only (refused by the config outside "test").
            if a in METADATA or a.is_unspecified or a.is_multicast:
                raise GuardError("address_forbidden")
            return
        if always_forbidden(addr):
            raise GuardError("address_forbidden")
        if self.mode == "cloud":
            if a.is_private or (a.version == 4 and a in CGNAT) or not a.is_global:
                raise GuardError("address_not_public")
            return
        if not _in(a, self.allowed_networks):
            raise GuardError("address_not_authorised")


class Resolver:
    """DNS resolution with explicit timeouts (system resolver or configured servers)."""

    def __init__(self, servers: tuple[str, ...] = (), port: int = 53, timeout: float = 5.0):
        # 5 s = operations.base.DNS_QUERY_TIMEOUT: the upper bound of one resolution.
        self._resolver = dns.resolver.Resolver(configure=not servers)
        if servers:
            self._resolver.nameservers = list(servers)
            self._resolver.port = port
        self._resolver.lifetime = timeout
        self._resolver.timeout = timeout

    @property
    def raw(self) -> dns.resolver.Resolver:
        return self._resolver

    def addresses(self, name: str) -> list[IPAddress]:
        out: list[IPAddress] = []
        for rdtype in ("A", "AAAA"):
            try:
                answer = self._resolver.resolve(name, rdtype)
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                continue
            except dns.exception.DNSException as exc:
                raise GuardError("dns_failure") from exc
            out.extend(ipaddress.ip_address(r.to_text()) for r in answer)
        return out


@dataclass
class Guard:
    policy: NetworkPolicy
    resolver: Resolver
    # Names already resolved in this task: name -> pinned address.
    pinned: dict[str, IPAddress] = field(default_factory=dict)

    def resolve(self, host: str) -> IPAddress:
        """Return the single validated address to use for ``host`` (pinned per task)."""
        host = host.strip().lower().rstrip(".")
        if not host:
            raise GuardError("host_empty")
        try:
            literal = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            literal = None
        if literal is not None:
            self.policy.check(literal)
            return literal
        if host in self.pinned:
            return self.pinned[host]
        addresses = self.resolver.addresses(host)
        if not addresses:
            raise GuardError("dns_no_address")
        for addr in addresses:  # any forbidden answer refuses the whole name
            self.policy.check(addr)
        chosen = sorted(addresses, key=lambda a: (a.version, int(a)))[0]
        self.pinned[host] = chosen
        return chosen

    def connect(self, host: str, port: int, timeout: float) -> tuple[socket.socket, IPAddress]:
        if not 0 < port < 65536:
            raise GuardError("port_invalid")
        addr = self.resolve(host)
        family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((str(addr), port))
        except OSError:
            sock.close()
            raise
        return sock, addr
