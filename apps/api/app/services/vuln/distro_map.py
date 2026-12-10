"""Distribution package -> CPE identity map (``distro-cpe-map/2``; Sprint 05.1, verified
in Sprint 05.2).

The map lives in ``distro_cpe_map.json`` next to this module. Every entry carries its
provenance (NVD CPE dictionary, Debian/Fedora/Alpine package metadata, CVE cross-check),
version rules and known limits, produced by ``scripts/verify_distro_cpe_map.py`` and
``scripts/build_distro_cpe_map.py``. It only proposes an identity for a collected package;
the identity is *declared* (``cpe_verified=False``) until an auditor verifies it. Lookup
is exact on the binary package name, then on the source package — never fuzzy. A package
with no entry is not correlated at all (never NOT_AFFECTED).
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.core.vuln import DISTRO_CPE_MAP_VERSION

_PATH = Path(__file__).with_name("distro_cpe_map.json")


@lru_cache(maxsize=1)
def _load() -> tuple[str, dict[str, tuple[tuple[str, str], ...]]]:
    data: dict[str, Any] = json.loads(_PATH.read_text(encoding="utf-8"))
    version = str(data["version"])
    if version != DISTRO_CPE_MAP_VERSION:
        raise RuntimeError(f"distro map version {version} != {DISTRO_CPE_MAP_VERSION}")
    table: dict[str, tuple[tuple[str, str], ...]] = {}
    for entry in data["entries"]:
        ids = tuple((str(v), str(p)) for v, p in entry["cpe"])
        for name in entry["names"]:
            if name in table:
                raise RuntimeError(f"duplicate package name in distro map: {name}")
            table[name] = ids
    return version, table


def map_version() -> str:
    return _load()[0]


def identities(name: str, source_package: str | None = None) -> list[tuple[str, str]]:
    """CPE (vendor, product) identities for a package, possibly empty."""
    table = _load()[1]
    if name in table:
        return list(table[name])
    if source_package and source_package in table:
        return list(table[source_package])
    return []


def cpe_string(vendor: str, product: str) -> str:
    return f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*"
