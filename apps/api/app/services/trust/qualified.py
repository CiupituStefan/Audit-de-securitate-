"""Trust anchors and qualified status from the verified EU trusted lists.

The platform's own validation (``signature.validate_pades``) builds chains to the
certificates of CA/QC services of accepted national lists that are still in force,
and decides "qualified" from the status of *the service whose certificate anchors the
chain*, at the signing time, with the service history: type CA/QC, status granted
then, and for electronic signatures. A provider's name in a list is not used.
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.trust import TrustedListService, TrustedListSnapshot
from app.services.trust import tsl


def current_snapshots(db: Session, now: datetime | None = None) -> list[TrustedListSnapshot]:
    """The latest accepted national list per territory, if still in force."""
    now = now or datetime.now(UTC)
    rows = db.scalars(
        select(TrustedListSnapshot)
        .where(TrustedListSnapshot.kind == "TL", TrustedListSnapshot.status == "ACCEPTED")
        .order_by(
            TrustedListSnapshot.territory,
            TrustedListSnapshot.sequence_number.desc(),
            TrustedListSnapshot.fetched_at.desc(),
        )
    ).all()
    latest: dict[str, TrustedListSnapshot] = {}
    for row in rows:
        latest.setdefault(row.territory, row)
    return [r for r in latest.values() if r.next_update is not None and r.next_update > now]


def _as_service(row: TrustedListService) -> dict[str, Any]:
    return {
        "tsp_name": row.tsp_name,
        "service_type": row.service_type,
        "service_name": row.service_name,
        "status": row.status,
        "status_from": row.status_from.isoformat() if row.status_from else None,
        "additional": row.additional,
        "qualifiers": row.qualifiers,
        "history": row.history,
    }


class TrustedListLookup:
    """Snapshot-bound view used during one validation (no further queries)."""

    def __init__(self, db: Session, now: datetime | None = None) -> None:
        self.snapshots = current_snapshots(db, now)
        ids = [s.id for s in self.snapshots]
        self.services: list[TrustedListService] = (
            list(
                db.scalars(
                    select(TrustedListService).where(
                        TrustedListService.snapshot_id.in_(ids),
                        TrustedListService.service_type == tsl.CA_QC,
                    )
                ).all()
            )
            if ids
            else []
        )
        # Qualified time stamps: services in force now.
        self.timestamp_services: list[TrustedListService] = (
            list(
                db.scalars(
                    select(TrustedListService).where(
                        TrustedListService.snapshot_id.in_(ids),
                        TrustedListService.service_type == tsl.QTST,
                        TrustedListService.status == tsl.GRANTED,
                    )
                ).all()
            )
            if ids
            else []
        )
        self.sources = [
            f"{s.territory} TL seq {s.sequence_number} sha256 {s.sha256} "
            f"(snapshot {s.id}, fetched {s.fetched_at.isoformat()})"
            for s in self.snapshots
        ]

    def anchor_certificates(self) -> list[bytes]:
        out: list[bytes] = []
        for svc in self.services:
            for b64 in svc.certificates:
                out.append(base64.b64decode(b64))
        return out

    def timestamp_certificates(self) -> list[bytes]:
        return [base64.b64decode(c) for svc in self.timestamp_services for c in svc.certificates]

    def qualification(self, anchor_sha256: str, moment: datetime) -> dict[str, Any]:
        matches = [s for s in self.services if anchor_sha256 in s.certificate_sha256]
        if not matches:
            return {"qualified": False, "reason": "anchor_not_in_trusted_list"}
        results = []
        for svc in matches:
            r = tsl.qualified_status_at(_as_service(svc), moment)
            r["service"] = {
                "tsp": svc.tsp_name,
                "name": svc.service_name,
                "territory": svc.territory,
                "snapshot_id": str(svc.snapshot_id),
            }
            if r.get("entry"):
                r["status_at_signing"] = r["entry"]["status"]
            r.pop("entry", None)
            results.append(r)
        granted = [r for r in results if r["qualified"]]
        return granted[0] if granted else results[0]
