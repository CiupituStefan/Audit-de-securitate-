"""DNS records for the sending domain (Sprint 06.4, R32): SPF, DKIM, DMARC.

``python -m app.cli mail-dns-records --domain D --selector S --dkim-key FILE ...``
prints the records to publish; ``mail-dns-check`` compares what DNS publishes with
them. Nothing here knows a real domain or provider: the operator passes the sending
domain, the provider's SPF include (from the provider's documentation) and the DMARC
report mailbox. The DKIM public key is derived from the private key the application
signs with (``CA_SMTP_DKIM_KEY``), so the published key cannot drift from the one used.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def _domain(value: str) -> str:
    d = value.strip().rstrip(".").lower()
    if len(d) > 253 or "." not in d or not all(LABEL.match(p) for p in d.split(".")):
        raise ValueError(f"not a domain name: {value!r}")
    return d


@dataclass(frozen=True)
class Record:
    name: str
    type: str
    value: str

    def zone_line(self) -> str:
        # TXT strings over 255 bytes are split into several quoted strings (RFC 7208 3.3).
        chunks = [self.value[i : i + 255] for i in range(0, len(self.value), 255)]
        quoted = " ".join(f'"{c}"' for c in chunks)
        return f"{self.name}. 3600 IN {self.type} {quoted}"


def dkim_public_value(private_pem: bytes) -> str:
    key = serialization.load_pem_private_key(private_pem, password=None)
    pub = key.public_key()
    if isinstance(key, rsa.RSAPrivateKey):
        if key.key_size < 2048:
            raise ValueError("DKIM RSA keys shorter than 2048 bits are refused")
        der = pub.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return f"v=DKIM1; k=rsa; p={base64.b64encode(der).decode()}"
    if isinstance(key, ed25519.Ed25519PrivateKey):
        raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return f"v=DKIM1; k=ed25519; p={base64.b64encode(raw).decode()}"
    raise ValueError("DKIM key must be RSA (>= 2048 bits) or Ed25519")


def records(
    *,
    domain: str,
    selector: str,
    dkim_private_pem: bytes,
    spf_include: list[str],
    spf_ip: list[str] | None = None,
    dmarc_rua: str,
    dmarc_policy: str = "quarantine",
    return_path_domain: str | None = None,
) -> list[Record]:
    d = _domain(domain)
    if not LABEL.match(selector.lower()):
        raise ValueError(f"not a DKIM selector: {selector!r}")
    if dmarc_policy not in ("none", "quarantine", "reject"):
        raise ValueError("DMARC policy must be none, quarantine or reject")
    if "@" not in dmarc_rua:
        raise ValueError("DMARC report address must be a mailbox")
    mechanisms = [f"include:{_domain(i)}" for i in spf_include]
    mechanisms += [f"ip4:{ip}" if ":" not in ip else f"ip6:{ip}" for ip in (spf_ip or [])]
    if not mechanisms:
        raise ValueError("SPF needs the provider's include or the relay's addresses")
    spf = "v=spf1 " + " ".join(mechanisms) + " -all"
    out = [
        Record(d, "TXT", spf),
        Record(f"{selector.lower()}._domainkey.{d}", "TXT", dkim_public_value(dkim_private_pem)),
        Record(
            f"_dmarc.{d}",
            "TXT",
            f"v=DMARC1; p={dmarc_policy}; adkim=s; aspf=r; pct=100; rua=mailto:{dmarc_rua}",
        ),
    ]
    if return_path_domain and _domain(return_path_domain) != d:
        # The bounce domain (envelope sender) needs its own SPF so SPF aligns (relaxed).
        out.append(Record(_domain(return_path_domain), "TXT", spf))
    return out


def _txt(name: str) -> list[str]:
    import dns.resolver

    try:
        answer = dns.resolver.resolve(name, "TXT", lifetime=10)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    return [b"".join(r.strings).decode() for r in answer]


def check(expected: list[Record]) -> list[tuple[Record, str, list[str]]]:
    """For each expected record: ("ok" | "missing" | "different", published values).
    SPF and DMARC are compared by their ``v=`` tag; DKIM by its key."""
    out: list[tuple[Record, str, list[str]]] = []
    for rec in expected:
        found = _txt(rec.name)
        tag = rec.value.split(";", 1)[0].split(" ", 1)[0]
        same_kind = [v for v in found if v.startswith(tag)]
        if not same_kind:
            out.append((rec, "missing", found))
        elif (
            any(_normal(v) == _normal(rec.value) for v in same_kind)
            and len([v for v in same_kind if v.startswith("v=spf1")]) <= 1
        ):
            out.append((rec, "ok", same_kind))
        else:
            out.append((rec, "different", same_kind))
    return out


def _normal(value: str) -> str:
    return re.sub(r"\s+", " ", value.replace("; ", ";").strip().rstrip(";"))
