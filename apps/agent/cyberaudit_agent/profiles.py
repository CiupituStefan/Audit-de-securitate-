"""The executor's own copy of the allowed profiles (independent of the platform).

A task is refused unless its profile key, version and exact operation list match an
entry here, and its limits do not exceed the ones below. A compromised or buggy
platform therefore cannot make the executor do anything outside this file.
"""

from __future__ import annotations

from dataclasses import dataclass

LIMITED_TCP_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995,
    1433, 3306, 3389, 5432, 6379, 8080, 8443, 9200, 27017,
)  # fmt: skip
DISCOVERY_PORTS: tuple[int, ...] = (22, 80, 135, 139, 443, 445, 3389)


@dataclass(frozen=True)
class LocalProfile:
    key: str
    version: int
    operations: tuple[str, ...]
    modes: frozenset[str]  # "cloud" / "local"
    max_timeout_seconds: int
    max_targets: int
    max_hosts: int
    max_rate: int
    ports: tuple[int, ...] = ()
    max_items: int = 0  # inventory profiles: most packages a task may ask for


_BOTH = frozenset({"cloud", "local"})

REGISTRY: dict[tuple[str, int], LocalProfile] = {
    (p.key, p.version): p
    for p in (
        LocalProfile("PASSIVE_RECON", 1, ("dns.records", "tls.certificate"), _BOTH, 120, 10, 1, 5),
        LocalProfile("DNS_SECURITY", 1, ("dns.records", "dns.security"), _BOTH, 120, 10, 1, 10),
        LocalProfile("TLS_SECURITY", 1, ("tls.certificate", "tls.protocols"), _BOTH, 180, 10, 1, 5),
        LocalProfile("HTTP_SECURITY", 1, ("http.headers", "http.redirects"), _BOTH, 180, 10, 1, 5),
        LocalProfile(
            "LIMITED_TCP_CONNECTIVITY", 1, ("tcp.connect",), _BOTH, 300, 5, 1, 20, LIMITED_TCP_PORTS
        ),
        LocalProfile(
            "WEB_PASSIVE_ANALYSIS", 1, ("web.passive",), frozenset({"cloud"}), 300, 3, 1, 5
        ),
        LocalProfile(
            "INTERNAL_ASSET_DISCOVERY",
            1,
            ("discovery.sweep",),
            frozenset({"local"}),
            900,
            1,
            256,
            20,
            DISCOVERY_PORTS,
        ),
        # Sprint 05.1: read-only software inventory of the host the agent runs on.
        # No network access at all (max_rate 1 / max_hosts 1 are formal), one target.
        LocalProfile(
            "SOFTWARE_INVENTORY_READONLY",
            1,
            ("inventory.packages",),
            frozenset({"local"}),
            300,
            1,
            1,
            1,
            max_items=20_000,
        ),
    )
}
