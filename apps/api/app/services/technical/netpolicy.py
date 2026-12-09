"""Server-side network policy for technical targets (Sprint 04).

The executors enforce the same rules again at connection time (after DNS resolution,
on every redirect hop); this module lets the API refuse obviously forbidden targets
before a task is even queued. It is defence in depth, not the only control.
"""

from __future__ import annotations

import ipaddress

from app.core.config import get_settings

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Cloud metadata endpoints (AWS/GCP/Azure/OpenStack IPv4, AWS IPv6).
METADATA_ADDRESSES: frozenset[IPAddress] = frozenset(
    {ipaddress.ip_address("169.254.169.254"), ipaddress.ip_address("fd00:ec2::254")}
)
# Shared address space (RFC 6598) is not flagged ``is_private`` by every Python version.
CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _unwrap(addr: IPAddress) -> IPAddress:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
        if addr.sixtofour is not None:
            return addr.sixtofour
    return addr


def always_forbidden(addr: IPAddress) -> bool:
    """Never a valid target, for any executor (loopback, link-local, metadata...)."""
    a = _unwrap(addr)
    return (
        a in METADATA_ADDRESSES
        or addr in METADATA_ADDRESSES
        or a.is_loopback
        or a.is_link_local
        or a.is_multicast
        or a.is_unspecified
        or a.is_reserved
    )


def test_public_networks() -> list[IPNetwork]:
    """Networks treated as public in *test* environments only (refused in production)."""
    return [
        ipaddress.ip_network(c, strict=False) for c in get_settings().technical_test_public_cidrs
    ]


def is_cloud_target_allowed(addr: IPAddress) -> bool:
    """Cloud scanners may only reach globally routable addresses."""
    a = _unwrap(addr)
    if any(a.version == n.version and a in n for n in test_public_networks()):
        return not (a in METADATA_ADDRESSES or a.is_unspecified or a.is_multicast)
    if always_forbidden(addr):
        return False
    if a.is_private or (a.version == 4 and a in CGNAT):
        return False
    return a.is_global


def parse_ip(value: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None
