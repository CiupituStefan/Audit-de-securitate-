"""Download, verify and keep the EU List of Trusted Lists and national trusted lists.

For each list, in order, and refused at the first failure:

1. HTTPS only, no redirects, bounded size and time;
2. the XML signature verifies with an allowed certificate (``tsl.verify_list``): for
   the LOTL one published in the Official Journal; for a national list one the
   verified LOTL announces for that territory;
3. the territory and list type are those expected;
4. the list is in force: issued (5 minutes clock skew) and its ``NextUpdate`` not
   passed (an expired list is refused, not used);
5. no rollback: the sequence number is not lower than the last accepted one, and the
   same sequence number with different content is refused.

Every attempt is stored (``trusted_list_snapshots``, append-only), refused ones with
the reason; an accepted list keeps its exact bytes (gzip) and SHA-256 so any later
decision can be re-checked. An identical download of the last accepted list is not
stored twice. Each attempt is an audit event; a refusal is logged at ERROR for alerting.
"""

from __future__ import annotations

import gzip
import logging
import ssl
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.trust import TrustedListService, TrustedListSnapshot
from app.services.audit import record_event
from app.services.trust import tsl
from app.services.trust.anchors import LotlAnchors, pinned_anchors

logger = logging.getLogger("cyberaudit.trust")

USER_AGENT = "CYBERAUDIT-PRO-trusted-lists/1 (read-only)"
CLOCK_SKEW = timedelta(minutes=5)
LOTL_TYPE = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists"
TL_TYPE = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric"
XML_MIME = "application/vnd.etsi.tsl+xml"


@dataclass
class SyncReport:
    lotl: dict[str, Any] = field(default_factory=dict)
    lists: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.lotl.get("status") in ("ACCEPTED", "UNCHANGED") and all(
            r.get("status") in ("ACCEPTED", "UNCHANGED") for r in self.lists.values()
        )

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "lotl": self.lotl, "lists": self.lists}


def fetch(url: str, *, transport: httpx.BaseTransport | None = None) -> bytes:
    settings = get_settings()
    if not url.startswith("https://"):
        raise tsl.TrustListError("not_https")
    verify: ssl.SSLContext | bool = True
    if settings.trust_ca_bundle:
        verify = ssl.create_default_context(cafile=settings.trust_ca_bundle)
    with httpx.Client(
        timeout=httpx.Timeout(settings.trust_timeout_seconds),
        transport=transport,
        proxy=settings.trust_proxy_url or None,
        verify=verify,
        trust_env=False,
        headers={"User-Agent": USER_AGENT},
        follow_redirects=False,
    ) as client:
        try:
            with client.stream("GET", url) as response:
                if response.status_code != 200:
                    raise tsl.TrustListError("http_status", str(response.status_code))
                chunks, total = [], 0
                for chunk in response.iter_bytes():
                    total += len(chunk)
                    if total > settings.trust_max_list_bytes:
                        raise tsl.TrustListError("too_large")
                    chunks.append(chunk)
                return b"".join(chunks)
        except httpx.HTTPError as exc:
            raise tsl.TrustListError("network", type(exc).__name__) from None


def latest_accepted(db: Session, kind: str, territory: str) -> TrustedListSnapshot | None:
    return db.scalars(
        select(TrustedListSnapshot)
        .where(
            TrustedListSnapshot.kind == kind,
            TrustedListSnapshot.territory == territory,
            TrustedListSnapshot.status == "ACCEPTED",
        )
        .order_by(TrustedListSnapshot.sequence_number.desc(), TrustedListSnapshot.fetched_at.desc())
    ).first()


def _reject(
    db: Session,
    *,
    kind: str,
    territory: str,
    location: str,
    error: tsl.TrustListError,
    checks: dict[str, Any],
    parent: TrustedListSnapshot | None = None,
    verified: tsl.VerifiedList | None = None,
    info: tsl.SchemeInfo | None = None,
) -> dict[str, Any]:
    row = TrustedListSnapshot(
        kind=kind,
        territory=territory,
        location=location[:500],
        status="REJECTED",
        reason=(error.code + (f": {error.detail}" if error.detail else ""))[:300],
        sequence_number=info.sequence_number if info else None,
        issued_at=info.issued_at if info else None,
        next_update=info.next_update if info else None,
        sha256=verified.sha256 if verified else None,
        size=verified.size if verified else None,
        signer_sha256=verified.signer_sha256 if verified else None,
        signer_subject=verified.signer_subject if verified else None,
        parent_id=parent.id if parent else None,
        checks=checks,
    )
    db.add(row)
    db.flush()
    logger.error(
        "trusted list refused",
        extra={"kind": kind, "territory": territory, "reason": row.reason},
    )
    record_event(
        db,
        action="trust.list_sync",
        outcome="failure",
        target_type="trusted_list",
        target_id=f"{kind}:{territory}",
        details={"snapshot_id": str(row.id), "reason": row.reason},
    )
    return {"status": "REJECTED", "reason": row.reason, "snapshot_id": str(row.id)}


def _check_list(
    info: tsl.SchemeInfo,
    *,
    territory: str,
    tsl_type: str,
    previous: TrustedListSnapshot | None,
    sha256: str,
    now: datetime,
    checks: dict[str, Any],
) -> None:
    checks["territory"] = info.territory
    if info.territory != territory:
        raise tsl.TrustListError("wrong_territory", info.territory)
    checks["tsl_type"] = info.tsl_type
    if info.tsl_type != tsl_type:
        raise tsl.TrustListError("wrong_type", info.tsl_type)
    checks["issued_at"] = info.issued_at.isoformat()
    if info.issued_at > now + CLOCK_SKEW:
        raise tsl.TrustListError("issued_in_future")
    checks["next_update"] = info.next_update.isoformat() if info.next_update else None
    if info.next_update is None:
        raise tsl.TrustListError("no_next_update")  # closed / discontinued list
    if info.next_update <= now:
        raise tsl.TrustListError("expired", info.next_update.isoformat())
    checks["sequence_number"] = info.sequence_number
    if previous is not None:
        checks["previous_sequence_number"] = previous.sequence_number
        assert previous.sequence_number is not None
        if info.sequence_number < previous.sequence_number:
            raise tsl.TrustListError(
                "rollback", f"{info.sequence_number} < {previous.sequence_number}"
            )
        if info.sequence_number == previous.sequence_number and sha256 != previous.sha256:
            raise tsl.TrustListError("same_sequence_different_content")


def _accept(
    db: Session,
    *,
    kind: str,
    territory: str,
    location: str,
    raw: bytes,
    verified: tsl.VerifiedList,
    info: tsl.SchemeInfo,
    verified_with: str,
    parent: TrustedListSnapshot | None,
    checks: dict[str, Any],
    service_count: int,
) -> TrustedListSnapshot:
    row = TrustedListSnapshot(
        kind=kind,
        territory=territory,
        location=location[:500],
        status="ACCEPTED",
        sequence_number=info.sequence_number,
        issued_at=info.issued_at,
        next_update=info.next_update,
        sha256=verified.sha256,
        size=verified.size,
        signer_sha256=verified.signer_sha256,
        signer_subject=verified.signer_subject,
        verified_with=verified_with[:300],
        parent_id=parent.id if parent else None,
        content=gzip.compress(raw, compresslevel=6, mtime=0),
        service_count=service_count,
        checks=checks,
    )
    db.add(row)
    db.flush()
    return row


def _process(
    db: Session,
    *,
    kind: str,
    territory: str,
    location: str,
    allowed: dict[str, bytes],
    verified_with: str,
    tsl_type: str,
    parent: TrustedListSnapshot | None,
    now: datetime,
    transport: httpx.BaseTransport | None,
    raw: bytes | None = None,
) -> tuple[dict[str, Any], TrustedListSnapshot | None, tsl.VerifiedList | None]:
    checks: dict[str, Any] = {"verified_with": verified_with, "allowed_signers": len(allowed)}
    verified = info = None
    try:
        if raw is None:
            raw = fetch(location, transport=transport)
        verified = tsl.verify_list(raw, allowed)
        checks["signature"] = "VALID"
        checks["signer_sha256"] = verified.signer_sha256
        info = tsl.scheme_info(verified.root)
        previous = latest_accepted(db, kind, territory)
        _check_list(
            info,
            territory=territory,
            tsl_type=tsl_type,
            previous=previous,
            sha256=verified.sha256,
            now=now,
            checks=checks,
        )
    except tsl.TrustListError as exc:
        result = _reject(
            db,
            kind=kind,
            territory=territory,
            location=location,
            error=exc,
            checks=checks,
            parent=parent,
            verified=verified,
            info=info,
        )
        return result, None, None
    if previous is not None and previous.sha256 == verified.sha256:
        return (
            {
                "status": "UNCHANGED",
                "sequence_number": info.sequence_number,
                "snapshot_id": str(previous.id),
                "next_update": info.next_update.isoformat() if info.next_update else None,
            },
            previous,
            verified,
        )
    row = _accept(
        db,
        kind=kind,
        territory=territory,
        location=location,
        raw=raw,
        verified=verified,
        info=info,
        verified_with=verified_with,
        parent=parent,
        checks=checks,
        service_count=len(tsl.services(verified.root)) if kind == "TL" else 0,
    )
    record_event(
        db,
        action="trust.list_sync",
        outcome="success",
        target_type="trusted_list",
        target_id=f"{kind}:{territory}",
        details={
            "snapshot_id": str(row.id),
            "sequence_number": info.sequence_number,
            "sha256": verified.sha256,
            "signer_sha256": verified.signer_sha256,
        },
    )
    return (
        {
            "status": "ACCEPTED",
            "sequence_number": info.sequence_number,
            "snapshot_id": str(row.id),
            "sha256": verified.sha256,
            "next_update": info.next_update.isoformat() if info.next_update else None,
        },
        row,
        verified,
    )


def _store_services(db: Session, snapshot: TrustedListSnapshot, root: Any) -> int:
    count = 0
    for svc in tsl.services(root):
        db.add(
            TrustedListService(
                snapshot_id=snapshot.id,
                territory=snapshot.territory,
                tsp_name=svc["tsp_name"],
                tsp_trade_names=svc["tsp_trade_names"],
                service_type=svc["service_type"] or "",
                service_name=svc["service_name"],
                status=svc["status"] or "",
                status_from=(
                    datetime.fromisoformat(svc["status_from"]) if svc["status_from"] else None
                ),
                additional=svc["additional"],
                qualifiers=svc["qualifiers"],
                certificate_sha256=svc["certificate_sha256"],
                certificates=svc["certificates"],
                certificate_subjects=svc["certificate_subjects"],
                subject_names=svc["subject_names"],
                skis=svc["skis"],
                history=svc["history"],
            )
        )
        count += 1
    db.flush()
    return count


def sync(
    db: Session,
    *,
    territories: list[str] | None = None,
    anchors: LotlAnchors | None = None,
    transport: httpx.BaseTransport | None = None,
    now: datetime | None = None,
    lotl_raw: bytes | None = None,
    list_raw: dict[str, bytes] | None = None,
) -> SyncReport:
    """One synchronisation run. ``lotl_raw`` / ``list_raw`` replace the download (offline
    import of files obtained another way; they are verified exactly the same)."""
    settings = get_settings()
    anchors = anchors or pinned_anchors()
    now = now or datetime.now(UTC)
    wanted = territories or [
        t.strip().upper() for t in settings.trust_territories.split(",") if t.strip()
    ]
    report = SyncReport()
    lotl_result, lotl_row, lotl_verified = _process(
        db,
        kind="LOTL",
        territory="EU",
        location=settings.trust_lotl_url,
        allowed=anchors.certificates,
        verified_with=f"oj:{anchors.reference}",
        tsl_type=LOTL_TYPE,
        parent=None,
        now=now,
        transport=transport,
        raw=lotl_raw,
    )
    report.lotl = lotl_result
    if lotl_row is None or lotl_verified is None:
        for territory in wanted:
            report.lists[territory] = {"status": "NOT_EXECUTED", "reason": "lotl_refused"}
        return report
    pointers = tsl.scheme_info(lotl_verified.root).pointers
    for territory in wanted:
        candidates = [
            p
            for p in pointers
            if p.territory == territory and (p.mime_type or "").lower() == XML_MIME
        ]
        if len(candidates) != 1 or not candidates[0].certificates:
            report.lists[territory] = _reject(
                db,
                kind="TL",
                territory=territory,
                location=settings.trust_lotl_url,
                error=tsl.TrustListError("no_pointer_in_lotl", str(len(candidates))),
                checks={},
                parent=lotl_row,
            )
            continue
        pointer = candidates[0]
        result, row, verified = _process(
            db,
            kind="TL",
            territory=territory,
            location=pointer.location,
            allowed=pointer.certificates,
            verified_with=f"lotl:{lotl_row.id}:seq{lotl_row.sequence_number}",
            tsl_type=TL_TYPE,
            parent=lotl_row,
            now=now,
            transport=transport,
            raw=(list_raw or {}).get(territory),
        )
        if result["status"] == "ACCEPTED" and row is not None and verified is not None:
            row_count = _store_services(db, row, verified.root)
            result["services"] = row_count
        report.lists[territory] = result
    return report
