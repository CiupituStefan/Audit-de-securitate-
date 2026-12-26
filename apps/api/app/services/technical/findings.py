"""Findings normalisation engine (Sprint 04).

Deterministic, server-side rules turn the raw observation of a **successful** check
into normalised findings. Rules only describe facts that the check actually observed
(an expired certificate, a missing header, an open port from the profile's fixed list,
a ZAP passive alert...). They never assign CVE identifiers or CVSS scores: a CVE can
only be recorded by a human auditor while reviewing the finding.

Every finding starts as ``DETECTED``; the scanner never issues a final conclusion.
De-duplication uses a fingerprint (rule + asset + target + discriminator) unique per
audit: a repeated observation updates ``last_seen_at`` / ``occurrences`` and links the
new evidence; a ``RESOLVED`` finding that is observed again becomes ``REOPENED``.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.contestations import CONTESTED_REJECT_FINDING
from app.core.errors import AppError
from app.core.technical import (
    FINDING_TRANSITIONS,
    CheckOutcome,
    Confidence,
    FindingStatus,
    Operation,
    Severity,
)
from app.db.base import utcnow
from app.models import Asset, TechnicalEvidence, TechnicalFinding


@dataclass(frozen=True)
class RuleMeta:
    category: str
    title: str  # English fallback; the web app renders localised text from the rule id
    recommendation: str


RULES: dict[str, RuleMeta] = {
    "tls.cert_expired": RuleMeta(
        "tls", "TLS certificate expired", "Renew the certificate and automate renewal."
    ),
    "tls.cert_expiring": RuleMeta(
        "tls", "TLS certificate expires soon", "Renew the certificate before it expires."
    ),
    "tls.hostname_mismatch": RuleMeta(
        "tls",
        "TLS certificate does not match the host name",
        "Issue a certificate whose subject alternative names cover this host.",
    ),
    "tls.untrusted_chain": RuleMeta(
        "tls",
        "TLS certificate chain is not trusted",
        "Use a certificate from a publicly trusted CA and serve the full chain.",
    ),
    "tls.self_signed": RuleMeta(
        "tls", "Self-signed TLS certificate", "Replace it with a certificate from a trusted CA."
    ),
    "tls.weak_key": RuleMeta(
        "tls",
        "Weak TLS certificate key",
        "Use RSA keys of at least 2048 bits or EC keys of at least 256 bits.",
    ),
    "tls.sha1_signature": RuleMeta(
        "tls", "Certificate signed with SHA-1", "Re-issue the certificate with SHA-256 or better."
    ),
    "tls.legacy_protocol": RuleMeta(
        "tls",
        "Legacy TLS protocol versions accepted",
        "Disable TLS 1.0 and TLS 1.1; keep TLS 1.2 and TLS 1.3.",
    ),
    "tls.no_modern_protocol": RuleMeta(
        "tls", "Neither TLS 1.2 nor TLS 1.3 accepted", "Enable TLS 1.2 and TLS 1.3."
    ),
    "http.missing_hsts": RuleMeta(
        "http",
        "Strict-Transport-Security header missing",
        "Send Strict-Transport-Security with a max-age of at least six months.",
    ),
    "http.missing_csp": RuleMeta(
        "http", "Content-Security-Policy header missing", "Define a restrictive CSP."
    ),
    "http.missing_xcto": RuleMeta(
        "http", "X-Content-Type-Options header missing", "Send X-Content-Type-Options: nosniff."
    ),
    "http.missing_frame_protection": RuleMeta(
        "http",
        "No clickjacking protection",
        "Send X-Frame-Options or a CSP frame-ancestors directive.",
    ),
    "http.version_disclosure": RuleMeta(
        "http",
        "Server software version disclosed",
        "Remove version details from Server / X-Powered-By headers.",
    ),
    "http.cookie_without_secure": RuleMeta(
        "http", "Cookie without the Secure flag", "Set the Secure attribute on cookies."
    ),
    "http.cookie_without_httponly": RuleMeta(
        "http",
        "Cookie without the HttpOnly flag",
        "Set HttpOnly on cookies that scripts do not need.",
    ),
    "http.no_https_redirect": RuleMeta(
        "http", "HTTP is not redirected to HTTPS", "Redirect all HTTP requests to HTTPS."
    ),
    "dns.spf_missing": RuleMeta("dns", "No SPF record", "Publish an SPF record ending in -all."),
    "dns.spf_permissive": RuleMeta(
        "dns", "SPF record allows any sender (+all)", "Replace +all with -all or ~all."
    ),
    "dns.spf_multiple": RuleMeta(
        "dns", "Multiple SPF records", "Merge them into a single SPF record."
    ),
    "dns.dmarc_missing": RuleMeta(
        "dns", "No DMARC record", "Publish a DMARC record, then move to p=quarantine or reject."
    ),
    "dns.dmarc_policy_none": RuleMeta(
        "dns", "DMARC policy is p=none", "Move the DMARC policy to quarantine or reject."
    ),
    "dns.caa_missing": RuleMeta(
        "dns", "No CAA record", "Publish CAA records naming the CAs allowed to issue."
    ),
    "dns.dnssec_unsigned": RuleMeta(
        "dns", "Zone not signed with DNSSEC", "Consider enabling DNSSEC for the zone."
    ),
    "tcp.risky_service_exposed": RuleMeta(
        "network",
        "Sensitive service port reachable",
        "Restrict access with a firewall / VPN unless public exposure is required.",
    ),
    "tcp.open_port": RuleMeta(
        "network", "Open TCP port", "Confirm that this service is expected to be reachable."
    ),
    "zap.passive_alert": RuleMeta(
        "web", "Passive web analysis alert", "Review the alert and apply the referenced fix."
    ),
    "discovery.unknown_host": RuleMeta(
        "inventory",
        "Host not present in the asset inventory",
        "Identify the host and add it to the inventory or decommission it.",
    ),
}

# Ports from LIMITED_TCP_PORTS whose exposure is a finding of its own.
RISKY_PORTS: dict[int, tuple[str, Severity]] = {
    21: ("ftp", Severity.MEDIUM),
    23: ("telnet", Severity.HIGH),
    445: ("smb", Severity.HIGH),
    1433: ("mssql", Severity.HIGH),
    3306: ("mysql", Severity.HIGH),
    3389: ("rdp", Severity.HIGH),
    5432: ("postgresql", Severity.HIGH),
    6379: ("redis", Severity.HIGH),
    9200: ("elasticsearch", Severity.HIGH),
    27017: ("mongodb", Severity.HIGH),
}

_ZAP_RISK = {
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFO,
}
_ZAP_CONFIDENCE = {
    "confirmed": Confidence.HIGH,
    "high": Confidence.HIGH,
    "medium": Confidence.MEDIUM,
    "low": Confidence.LOW,
}
_VERSION_RE = re.compile(r"\d+\.\d+")


@dataclass
class Observation:
    rule_id: str
    severity: Severity
    confidence: Confidence
    discriminator: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    external_title: str | None = None
    references: list[str] = field(default_factory=list)


def _str(value: Any, limit: int = 300) -> str:
    return str(value)[:limit] if value is not None else ""


def _tls_certificate(raw: dict[str, Any]) -> list[Observation]:
    out: list[Observation] = []
    days = raw.get("days_remaining")
    if isinstance(days, int):
        if days < 0:
            out.append(
                Observation(
                    "tls.cert_expired", Severity.HIGH, Confidence.HIGH, params={"days": days}
                )
            )
        elif days <= 30:
            sev = Severity.MEDIUM if days <= 14 else Severity.LOW
            out.append(
                Observation("tls.cert_expiring", sev, Confidence.HIGH, params={"days": days})
            )
    if raw.get("hostname_match") is False:
        out.append(
            Observation(
                "tls.hostname_mismatch",
                Severity.HIGH,
                Confidence.HIGH,
                params={"san": [_str(s, 253) for s in (raw.get("san") or [])][:20]},
            )
        )
    if raw.get("self_signed") is True:
        out.append(Observation("tls.self_signed", Severity.MEDIUM, Confidence.HIGH))
    elif raw.get("chain_trusted") is False:
        out.append(
            Observation(
                "tls.untrusted_chain",
                Severity.MEDIUM,
                Confidence.MEDIUM,
                params={"error": _str(raw.get("verify_error"), 200)},
            )
        )
    key_type, bits = raw.get("key_type"), raw.get("key_bits")
    if isinstance(bits, int) and (
        (key_type == "RSA" and bits < 2048) or (key_type == "EC" and bits < 256)
    ):
        out.append(
            Observation(
                "tls.weak_key",
                Severity.HIGH,
                Confidence.HIGH,
                params={"key_type": key_type, "bits": bits},
            )
        )
    sig = _str(raw.get("signature_algorithm"), 80).lower()
    if "sha1" in sig:
        out.append(
            Observation(
                "tls.sha1_signature", Severity.MEDIUM, Confidence.HIGH, params={"algorithm": sig}
            )
        )
    return out


def _tls_protocols(raw: dict[str, Any]) -> list[Observation]:
    protocols = raw.get("protocols") or {}
    if not isinstance(protocols, dict):
        return []
    legacy = [p for p in ("TLSv1", "TLSv1.1") if protocols.get(p) is True]
    out: list[Observation] = []
    if legacy:
        out.append(
            Observation(
                "tls.legacy_protocol",
                Severity.MEDIUM,
                Confidence.HIGH,
                params={"protocols": legacy},
            )
        )
    if protocols.get("TLSv1.2") is False and protocols.get("TLSv1.3") is False:
        out.append(Observation("tls.no_modern_protocol", Severity.HIGH, Confidence.HIGH))
    return out


def _http_headers(raw: dict[str, Any]) -> list[Observation]:
    headers = {str(k).lower(): _str(v, 500) for k, v in (raw.get("headers") or {}).items()}
    final_url = _str(raw.get("final_url") or raw.get("url"), 500)
    is_https = final_url.lower().startswith("https://")
    out: list[Observation] = []
    if is_https and "strict-transport-security" not in headers:
        out.append(Observation("http.missing_hsts", Severity.MEDIUM, Confidence.HIGH))
    csp = headers.get("content-security-policy", "")
    if not csp:
        out.append(Observation("http.missing_csp", Severity.LOW, Confidence.HIGH))
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        out.append(Observation("http.missing_xcto", Severity.LOW, Confidence.HIGH))
    if "x-frame-options" not in headers and "frame-ancestors" not in csp.lower():
        out.append(Observation("http.missing_frame_protection", Severity.LOW, Confidence.HIGH))
    for name in ("server", "x-powered-by"):
        value = headers.get(name, "")
        if value and _VERSION_RE.search(value):
            out.append(
                Observation(
                    "http.version_disclosure",
                    Severity.INFO,
                    Confidence.HIGH,
                    discriminator=name,
                    params={"header": name, "value": value[:120]},
                )
            )
    for cookie in raw.get("cookies") or []:
        if not isinstance(cookie, dict):
            continue
        cname = _str(cookie.get("name"), 100)
        if is_https and cookie.get("secure") is False:
            out.append(
                Observation(
                    "http.cookie_without_secure",
                    Severity.LOW,
                    Confidence.HIGH,
                    discriminator=cname,
                    params={"cookie": cname},
                )
            )
        if cookie.get("httponly") is False:
            out.append(
                Observation(
                    "http.cookie_without_httponly",
                    Severity.LOW,
                    Confidence.MEDIUM,
                    discriminator=cname,
                    params={"cookie": cname},
                )
            )
    return out


def _http_redirects(raw: dict[str, Any]) -> list[Observation]:
    if raw.get("https_enforced") is False and raw.get("redirect_blocked") is None:
        return [
            Observation(
                "http.no_https_redirect",
                Severity.MEDIUM,
                Confidence.HIGH,
                params={"final_url": _str(raw.get("final_url"), 300)},
            )
        ]
    return []


def _dns_security(raw: dict[str, Any]) -> list[Observation]:
    out: list[Observation] = []
    spf = raw.get("spf") or {}
    if spf.get("present") is False:
        out.append(Observation("dns.spf_missing", Severity.LOW, Confidence.HIGH))
    else:
        if spf.get("all") == "+all":
            out.append(Observation("dns.spf_permissive", Severity.HIGH, Confidence.HIGH))
        if spf.get("multiple") is True:
            out.append(Observation("dns.spf_multiple", Severity.MEDIUM, Confidence.HIGH))
    dmarc = raw.get("dmarc") or {}
    if dmarc.get("present") is False:
        out.append(Observation("dns.dmarc_missing", Severity.LOW, Confidence.HIGH))
    elif dmarc.get("policy") == "none":
        out.append(Observation("dns.dmarc_policy_none", Severity.LOW, Confidence.HIGH))
    if (raw.get("caa") or {}).get("present") is False:
        out.append(Observation("dns.caa_missing", Severity.INFO, Confidence.HIGH))
    if (raw.get("dnssec") or {}).get("signed") is False:
        out.append(Observation("dns.dnssec_unsigned", Severity.INFO, Confidence.MEDIUM))
    return out


def _tcp_connect(raw: dict[str, Any]) -> list[Observation]:
    out: list[Observation] = []
    for entry in raw.get("ports") or []:
        if not isinstance(entry, dict) or entry.get("state") != "open":
            continue
        port = entry.get("port")
        if not isinstance(port, int):
            continue
        if port in RISKY_PORTS:
            service, sev = RISKY_PORTS[port]
            out.append(
                Observation(
                    "tcp.risky_service_exposed",
                    sev,
                    Confidence.MEDIUM,
                    discriminator=str(port),
                    params={"port": port, "service": service},
                )
            )
        else:
            out.append(
                Observation(
                    "tcp.open_port",
                    Severity.INFO,
                    Confidence.HIGH,
                    discriminator=str(port),
                    params={"port": port, "service": _str(entry.get("service"), 40)},
                )
            )
    return out


def _web_passive(raw: dict[str, Any]) -> list[Observation]:
    out: list[Observation] = []
    seen: set[str] = set()
    for alert in raw.get("alerts") or []:
        if not isinstance(alert, dict):
            continue
        confidence = _ZAP_CONFIDENCE.get(_str(alert.get("confidence"), 20).lower())
        severity = _ZAP_RISK.get(_str(alert.get("risk"), 20).lower())
        if confidence is None or severity is None:  # e.g. "False Positive"
            continue
        plugin = _str(alert.get("plugin_id"), 20)
        key = f"{plugin}|{_str(alert.get('url'), 300)}"
        if key in seen:
            continue
        seen.add(key)
        refs = [r for r in _str(alert.get("reference"), 2000).split() if r.startswith("http")][:5]
        cwe = alert.get("cwe_id")
        if isinstance(cwe, int) and cwe > 0:
            refs.append(f"CWE-{cwe}")
        out.append(
            Observation(
                "zap.passive_alert",
                severity,
                confidence,
                discriminator=key,
                params={"plugin_id": plugin, "url": _str(alert.get("url"), 300)},
                external_title=_str(alert.get("name"), 300) or None,
                references=refs,
            )
        )
    return out


def _discovery(raw: dict[str, Any], known_ips: set[str]) -> list[Observation]:
    out: list[Observation] = []
    for host in raw.get("hosts") or []:
        if not isinstance(host, dict):
            continue
        ip = _str(host.get("ip"), 45)
        if not ip or ip in known_ips:
            continue
        ports = [p for p in (host.get("open_ports") or []) if isinstance(p, int)][:20]
        out.append(
            Observation(
                "discovery.unknown_host",
                Severity.INFO,
                Confidence.MEDIUM,
                discriminator=ip,
                params={"ip": ip, "open_ports": ports},
            )
        )
    return out


def observations(
    operation: str, raw: dict[str, Any], *, known_ips: set[str] | None = None
) -> list[Observation]:
    """Pure function: raw observation -> findings candidates."""
    if operation == Operation.TLS_CERTIFICATE:
        return _tls_certificate(raw)
    if operation == Operation.TLS_PROTOCOLS:
        return _tls_protocols(raw)
    if operation == Operation.HTTP_HEADERS:
        return _http_headers(raw)
    if operation == Operation.HTTP_REDIRECTS:
        return _http_redirects(raw)
    if operation == Operation.DNS_SECURITY:
        return _dns_security(raw)
    if operation == Operation.TCP_CONNECT:
        return _tcp_connect(raw)
    if operation == Operation.WEB_PASSIVE:
        return _web_passive(raw)
    if operation == Operation.DISCOVERY_SWEEP:
        return _discovery(raw, known_ips or set())
    return []  # dns.records: informational evidence only


def fingerprint(rule_id: str, asset_id: uuid.UUID | None, target: str, discriminator: str) -> str:
    material = f"{rule_id}|{asset_id or ''}|{target.lower()}|{discriminator}"
    return hashlib.sha256(material.encode()).hexdigest()


def normalize(
    db: Session,
    evidence: TechnicalEvidence,
    raw: dict[str, Any],
    *,
    now: datetime | None = None,
) -> list[TechnicalFinding]:
    """Create / update findings from one piece of evidence. Only ``success`` counts."""
    if evidence.outcome != CheckOutcome.SUCCESS:
        return []
    now = now or utcnow()
    known_ips: set[str] = set()
    if evidence.check_type == Operation.DISCOVERY_SWEEP:
        known_ips = {
            ip
            for ip in db.scalars(
                select(Asset.ip_address).where(
                    Asset.organization_id == evidence.organization_id,
                    Asset.ip_address.is_not(None),
                )
            )
            if ip
        }
    touched: list[TechnicalFinding] = []
    for obs in observations(evidence.check_type, raw, known_ips=known_ips):
        meta = RULES[obs.rule_id]
        fp = fingerprint(obs.rule_id, evidence.asset_id, evidence.target, obs.discriminator)
        finding = db.scalar(
            select(TechnicalFinding).where(
                TechnicalFinding.audit_id == evidence.audit_id,
                TechnicalFinding.fingerprint == fp,
            )
        )
        if finding is None:
            finding = TechnicalFinding(
                audit_id=evidence.audit_id,
                organization_id=evidence.organization_id,
                asset_id=evidence.asset_id,
                target=evidence.target,
                fingerprint=fp,
                rule_id=obs.rule_id,
                category=meta.category,
                severity=obs.severity,
                confidence=obs.confidence,
                status=FindingStatus.DETECTED,
                source=evidence.source,
                scanner=evidence.scanner_name,
                params=obs.params,
                external_title=obs.external_title,
                references=obs.references,
                first_seen_at=now,
                last_seen_at=now,
                occurrences=1,
            )
            db.add(finding)
            finding.evidence.append(evidence)
        else:
            finding.last_seen_at = now
            finding.occurrences += 1
            finding.params = obs.params
            if evidence not in finding.evidence:
                finding.evidence.append(evidence)
            if finding.status == FindingStatus.RESOLVED:
                finding.status = FindingStatus.REOPENED
        touched.append(finding)
    return touched


def apply_review(
    finding: TechnicalFinding,
    to: FindingStatus,
    note: str | None,
    actor: uuid.UUID,
    *,
    cve: str | None = None,
    severity: Severity | None = None,
    contested: bool = False,
) -> FindingStatus:
    """The human review of a finding (the caller holds the row lock and records the
    audit event). ``contested``: the decision of an upheld contestation (Sprint 11),
    which may also reject a finding whose remediation already started. Returns the
    previous status."""
    previous = finding.status
    allowed = FINDING_TRANSITIONS.get(previous, frozenset())
    if contested and previous in CONTESTED_REJECT_FINDING:
        allowed = allowed | {FindingStatus.REJECTED}
    if to not in allowed:
        raise AppError(
            "technical.finding_transition_invalid",
            status.HTTP_409_CONFLICT,
            current=previous.value,
            target=to.value,
        )
    if to in (FindingStatus.CONFIRMED, FindingStatus.REJECTED) and not (note or "").strip():
        raise AppError("technical.finding_note_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
    finding.status = to
    finding.review_note = note
    finding.reviewed_by_user_id = actor
    finding.reviewed_at = utcnow()
    if cve is not None:
        finding.cve = cve
    if severity is not None:
        finding.severity = severity
    return previous
