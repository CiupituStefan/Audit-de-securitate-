"""Reusable server-side validators for technical identifiers.

Validators raise ``ValueError`` with an i18n key; the error handler turns it into a
localised field error.
"""

from __future__ import annotations

import ipaddress
import re

_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_HOSTNAME = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$")
_DOMAIN_PATTERN = re.compile(rf"^(?:\*\.)?{_LABEL}(?:\.{_LABEL})+$")

MAX_LIST_ITEMS = 200
MAX_ITEM_LENGTH = 255
# Declared ranges broader than this are refused (e.g. 0.0.0.0/0 or a /4).
MIN_IPV4_PREFIX = 8
MIN_IPV6_PREFIX = 32


def clean_list(values: list[str] | None) -> list[str]:
    """Strip, drop empties, de-duplicate (order kept) and bound a list of strings."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in values or []:
        item = raw.strip()
        if not item:
            continue
        if len(item) > MAX_ITEM_LENGTH:
            raise ValueError("validation.item_too_long")
        if item.lower() not in seen:
            seen.add(item.lower())
            out.append(item)
    if len(out) > MAX_LIST_ITEMS:
        raise ValueError("validation.too_many_items")
    return out


def normalize_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise ValueError("validation.invalid_ip") from None


def normalize_network(value: str) -> str:
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise ValueError("validation.invalid_network") from None
    min_prefix = MIN_IPV4_PREFIX if net.version == 4 else MIN_IPV6_PREFIX
    if net.prefixlen < min_prefix:
        raise ValueError("validation.network_too_broad")
    return str(net)


def normalize_hostname(value: str) -> str:
    host = value.strip().lower().rstrip(".")
    if not host or len(host) > 253 or not _HOSTNAME.match(host):
        raise ValueError("validation.invalid_hostname")
    return host


def normalize_domain_pattern(value: str) -> str:
    dom = value.strip().lower().rstrip(".")
    if len(dom) > 253 or not _DOMAIN_PATTERN.match(dom):
        raise ValueError("validation.invalid_domain")
    return dom
