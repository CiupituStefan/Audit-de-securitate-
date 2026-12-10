"""dns.records and dns.security: plain DNS queries (no zone transfers, no brute force)."""

from __future__ import annotations

from typing import Any

import dns.exception
import dns.flags
import dns.resolver

from cyberaudit_agent.operations.base import (
    DNS_QUERY_TIMEOUT,
    FAILED,
    INCOMPLETE,
    SUCCESS,
    UNAVAILABLE,
    OpContext,
    OpResult,
)

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA")


def _query(ctx: OpContext, name: str, rdtype: str) -> tuple[list[str], str | None]:
    """One query, bounded by DNS_QUERY_TIMEOUT: dnspython owns the socket, so a query
    in flight cannot be aborted by a stop; it ends at the latest when the bound passes."""
    ctx.check()
    try:
        answer = ctx.resolver.raw.resolve(name, rdtype, lifetime=ctx.timeout(DNS_QUERY_TIMEOUT))
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return [], None
    except dns.exception.Timeout:
        return [], "timeout"
    except dns.exception.DNSException:
        return [], "error"
    return sorted(r.to_text()[:500] for r in answer)[:50], None


def records(ctx: OpContext, host: str) -> OpResult:
    out: dict[str, list[str]] = {}
    errors: dict[str, str] = {}
    for rdtype in RECORD_TYPES:
        ctx.check()
        values, err = _query(ctx, host, rdtype)
        out[rdtype] = values
        if err:
            errors[rdtype] = err
    raw: dict[str, Any] = {"name": host, "records": out, "errors": errors}
    if len(errors) == len(RECORD_TYPES):
        return OpResult("dns.records", host, UNAVAILABLE, raw, error_code="dns_unavailable")
    if errors:
        return OpResult("dns.records", host, INCOMPLETE, raw, error_code="dns_partial")
    if not any(out.values()):
        return OpResult("dns.records", host, FAILED, raw, error_code="nxdomain_or_empty")
    return OpResult("dns.records", host, SUCCESS, raw)


def _txt(values: list[str]) -> list[str]:
    return [v.replace('" "', "").strip('"') for v in values]


def security(ctx: OpContext, host: str) -> OpResult:
    ctx.check()
    txt, e1 = _query(ctx, host, "TXT")
    spf = [t for t in _txt(txt) if t.lower().startswith("v=spf1")]
    all_mech = None
    if spf:
        for token in spf[0].split():
            if token.lower().endswith("all"):
                all_mech = token.lower()
    ctx.check()
    dmarc_txt, e2 = _query(ctx, f"_dmarc.{host}", "TXT")
    dmarc = [t for t in _txt(dmarc_txt) if t.lower().startswith("v=dmarc1")]
    policy = None
    if dmarc:
        for part in dmarc[0].split(";"):
            k, _, v = part.strip().partition("=")
            if k.lower() == "p":
                policy = v.strip().lower()
    ctx.check()
    caa, e3 = _query(ctx, host, "CAA")
    ctx.check()
    dnskey, e4 = _query(ctx, host, "DNSKEY")
    errors = {k: v for k, v in (("spf", e1), ("dmarc", e2), ("caa", e3), ("dnssec", e4)) if v}
    raw = {
        "domain": host,
        "spf": {
            "present": bool(spf),
            "record": spf[0] if spf else None,
            "all": all_mech,
            "multiple": len(spf) > 1,
        },
        "dmarc": {"present": bool(dmarc), "record": dmarc[0] if dmarc else None, "policy": policy},
        "caa": {"present": bool(caa), "records": caa},
        "dnssec": {"signed": bool(dnskey), "checked_name": host},
        "errors": errors,
    }
    if errors:
        return OpResult("dns.security", host, INCOMPLETE, raw, error_code="dns_partial")
    return OpResult("dns.security", host, SUCCESS, raw)
