"""Software inventory ingestion (Sprint 05.1).

Called by the technical orchestrator when an enrolled agent reports the results of a
signed ``SOFTWARE_INVENTORY_READONLY`` task. Everything that identifies *where* the data
comes from (organisation, asset, audit, task, agent, scope version, authorisation) is
taken from the task row on the platform — never from the agent's payload or from a
client request — so provenance cannot be altered by the client.

Rules:

* the agent payload is validated field by field (types, lengths, known managers); a bad
  record is skipped and makes the collection ``partial``;
* batches must belong to one collection and be complete (``batch`` 1..n, the announced
  totals); otherwise ``partial``;
* collection status: ``complete`` | ``partial`` | ``unknown`` (no package manager) |
  ``failed`` (nothing collected, e.g. target not the agent host) | ``interrupted``;
* collected packages become ``asset_software`` rows with source ``agent_collected``:
  a *collected* statement, distinct from declared / document / auditor-verified items,
  with the identity proposed by ``distro-cpe-map`` left unverified. A collected package
  is never by itself proof that a product is vulnerable;
* a version change flags the related matches for review (never closes anything);
* a package missing from a **complete** collection is retired (kept for history) and its
  matches are flagged; partial, unknown, failed and interrupted collections never retire.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.vuln import SoftwareSource
from app.db.base import utcnow
from app.models import Agent, TechnicalEvidence, TechnicalTask
from app.models.vulnerability import AssetSoftware, SoftwareInventoryCollection
from app.services.vuln import distro_map
from app.services.vuln.workflow import flag_software_change

INVENTORY_PROFILE = "SOFTWARE_INVENTORY_READONLY"
MANAGERS = frozenset({"dpkg", "rpm", "apk"})
AGENT_STATUSES = frozenset({"complete", "partial", "unknown"})
SOURCE_STATUSES = frozenset({"ok", "absent", "unreadable", "partial", "unavailable"})
MAX_NAME = 200
MAX_VERSION = 100
MAX_ARCH = 64
MAX_PACKAGES = 20_000
OS_RELEASE_KEYS = ("ID", "ID_LIKE", "VERSION_ID", "VERSION_CODENAME", "PRETTY_NAME")


def _text(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("not_text")
    text = value.strip()
    if len(text) > limit or any(ord(c) < 32 for c in text):
        raise ValueError("bad_text")
    return text or None


def _package(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("not_object")
    manager = raw.get("manager")
    if manager not in MANAGERS:
        raise ValueError("unknown_manager")
    name = _text(raw.get("name"), MAX_NAME)
    if not name:
        raise ValueError("no_name")
    return {
        "manager": manager,
        "name": name,
        "version": _text(raw.get("version"), MAX_VERSION),
        "arch": _text(raw.get("arch"), MAX_ARCH),
        "source_package": _text(raw.get("source_package"), MAX_NAME),
        "distributor": _text(raw.get("distributor"), MAX_NAME),
        "epoch": _text(raw.get("epoch"), 20),
        "upstream_version": _text(raw.get("upstream_version"), MAX_VERSION),
        "release": _text(raw.get("release"), MAX_VERSION),
    }


def _sources(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(raw, list):
        return out
    for s in raw[:10]:
        if not isinstance(s, dict) or s.get("manager") not in MANAGERS:
            continue
        status = s.get("status") if s.get("status") in SOURCE_STATUSES else "unknown"
        count = s.get("count")
        out.append(
            {
                "manager": s["manager"],
                "status": status,
                "count": count if isinstance(count, int) and count >= 0 else None,
                "error": _safe(s.get("error"), 60),
                "tool_version": _safe(s.get("tool_version"), 60),
            }
        )
    return out


def _safe(value: Any, limit: int) -> str | None:
    try:
        return _text(value, limit)
    except ValueError:
        return None


def _os_release(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for key in OS_RELEASE_KEYS:
        value = _safe(raw.get(key), MAX_NAME)
        if value:
            out[key] = value
    return out


def _sha256(packages: list[dict[str, Any]]) -> str:
    ordered = sorted(
        packages,
        key=lambda p: (p["manager"], p["name"], p["arch"] or "", p["version"] or ""),
    )
    canonical = json.dumps(ordered, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _collected_at(raw: Any) -> datetime | None:
    if not isinstance(raw, str):
        return None
    try:
        value = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return value if value.tzinfo is not None else None


def ingest(
    db: Session,
    task: TechnicalTask,
    executor: Agent,
    stored: list[tuple[TechnicalEvidence, dict[str, Any]]],
    *,
    interrupted: bool,
) -> SoftwareInventoryCollection | None:
    """Record one collection and update the asset's collected software."""
    if task.profile_key != INVENTORY_PROFILE or task.asset_id is None:
        return None
    errors: set[str] = set()
    packages: list[dict[str, Any]] = []
    meta: dict[str, Any] | None = None
    batches_seen: set[int] = set()
    batches_expected = 0
    for ev, raw in stored:
        if ev.error_code:
            errors.add(ev.error_code[:60])
        coll = raw.get("collection") if isinstance(raw, dict) else None
        pkgs = raw.get("packages") if isinstance(raw, dict) else None
        if not isinstance(coll, dict) or not isinstance(pkgs, list):
            continue  # e.g. target_not_local_host: no collection at all
        if meta is None:
            meta = coll
        elif coll.get("collection_id") != meta.get("collection_id"):
            errors.add("batch_mismatch")
            continue
        batch, total = coll.get("batch"), coll.get("batches")
        if not isinstance(batch, int) or not isinstance(total, int) or not 1 <= batch <= total:
            errors.add("batch_mismatch")
            continue
        if batch in batches_seen:
            errors.add("batch_duplicate")
            continue
        batches_seen.add(batch)
        batches_expected = max(batches_expected, total)
        for p in pkgs:
            try:
                packages.append(_package(p))
            except ValueError:
                errors.add("invalid_package_record")
            if len(packages) > MAX_PACKAGES:
                errors.add("package_limit")
                packages = packages[:MAX_PACKAGES]
                break

    agent_status = meta.get("status") if meta else None
    announced = meta.get("total_packages") if meta else None
    if meta is not None:
        if batches_seen != set(range(1, batches_expected + 1)):
            errors.add("batch_missing")
        if not isinstance(announced, int) or announced != len(packages):
            errors.add("package_count_mismatch")
        if agent_status not in AGENT_STATUSES:
            errors.add("unknown_collection_status")
        if meta.get("truncated"):
            errors.add("package_limit")
    if interrupted:
        status = "interrupted"
    elif meta is None:
        status = "failed"
    elif agent_status == "unknown":
        status = "unknown"
    elif agent_status == "complete" and not errors:
        status = "complete"
    else:
        status = "partial"

    now = utcnow()
    collection = SoftwareInventoryCollection(
        organization_id=task.client_organization_id,
        asset_id=task.asset_id,
        audit_id=task.audit_id,
        task_id=task.id,
        agent_id=executor.id,
        agent_version=(executor.version or "")[:60] or None,
        scope_version_id=task.scope_version_id,
        authorization_id=task.authorization_id,
        status=status,
        sources=_sources(meta.get("sources") if meta else None),
        os_release=_os_release((meta.get("host") or {}).get("os_release") if meta else None),
        total_packages=announced if isinstance(announced, int) and announced >= 0 else 0,
        received_packages=len(packages),
        batches_expected=batches_expected,
        batches_received=len(batches_seen),
        evidence_ids=[str(ev.id) for ev, _ in stored][:300],
        sha256=_sha256(packages),
        error_codes=sorted(errors)[:50],
        collected_at=_collected_at(meta.get("started_at")) if meta else None,
        received_at=now,
    )
    db.add(collection)
    db.flush()
    if packages:
        evidence_by_batch = {
            (raw.get("collection") or {}).get("batch"): ev
            for ev, raw in stored
            if isinstance(raw, dict) and isinstance(raw.get("collection"), dict)
        }
        first_ev = next(iter(evidence_by_batch.values()), None)
        _apply(db, task, collection, packages, first_ev, now)
    db.flush()
    return collection


def _provenance(
    task: TechnicalTask, collection: SoftwareInventoryCollection, manager: str
) -> dict[str, Any]:
    return {
        "organization_id": str(task.client_organization_id),
        "asset_id": str(task.asset_id),
        "audit_id": str(task.audit_id),
        "task_id": str(task.id),
        "agent_id": str(collection.agent_id) if collection.agent_id else None,
        "agent_version": collection.agent_version,
        "scope_version_id": str(task.scope_version_id),
        "authorization_id": str(task.authorization_id),
        "collection_id": str(collection.id),
        "collection_status": collection.status,
        "collection_sha256": collection.sha256,
        "inventory_source": manager,
        "collected_at": collection.collected_at.isoformat() if collection.collected_at else None,
        "received_at": collection.received_at.isoformat(),
    }


def _row_values(
    task: TechnicalTask,
    collection: SoftwareInventoryCollection,
    p: dict[str, Any],
) -> dict[str, Any]:
    ids = distro_map.identities(p["name"], p["source_package"])
    first = ids[0] if ids else None
    return {
        "vendor": p["distributor"],
        "product": p["name"],
        "version": p["version"],
        "package_manager": p["manager"],
        "architecture": p["arch"],
        "distributor": p["distributor"],
        "source_package": p["source_package"],
        "cpe": distro_map.cpe_string(*first) if first else None,
        "cpe_vendor": first[0] if first else None,
        "cpe_product": first[1] if first else None,
        "evidence": {
            "provenance": _provenance(task, collection, p["manager"]),
            "package": {
                k: p[k] for k in ("epoch", "upstream_version", "release") if p.get(k) is not None
            },
            "mapping": {
                "version": distro_map.map_version(),
                "cpe": [list(i) for i in ids],
                "status": "declared" if ids else "unmapped",
            },
        },
    }


def _apply(
    db: Session,
    task: TechnicalTask,
    collection: SoftwareInventoryCollection,
    packages: list[dict[str, Any]],
    evidence: TechnicalEvidence | None,
    now: datetime,
) -> None:
    live = db.scalars(
        select(AssetSoftware).where(
            AssetSoftware.organization_id == task.client_organization_id,
            AssetSoftware.asset_id == task.asset_id,
            AssetSoftware.source == SoftwareSource.AGENT_COLLECTED,
            AssetSoftware.retired_at.is_(None),
        )
    ).all()
    existing: dict[tuple[str, str, str], list[AssetSoftware]] = {}
    for sw in live:
        key = (sw.package_manager or "", sw.product, sw.architecture or "")
        existing.setdefault(key, []).append(sw)
    incoming: dict[tuple[str, str, str], dict[str | None, dict[str, Any]]] = {}
    for p in packages:
        key = (p["manager"], p["name"], p["arch"] or "")
        incoming.setdefault(key, {})[p["version"]] = p  # identical duplicates collapse

    complete = collection.status == "complete"
    counts = {"created": 0, "updated": 0, "unchanged": 0, "retired": 0}

    def refresh(sw: AssetSoftware, p: dict[str, Any]) -> None:
        values = _row_values(task, collection, p)
        previous_mapping = (sw.evidence or {}).get("mapping")
        if sw.cpe_verified or (previous_mapping or {}).get("overridden"):
            # An auditor's identity decision is kept; only provenance is refreshed.
            for k in ("cpe", "cpe_vendor", "cpe_product"):
                values.pop(k)
            values["evidence"]["mapping"] = previous_mapping
        verification = {
            k: v
            for k, v in (sw.evidence or {}).items()
            if k in ("verification_method", "version_verified", "note")
        }
        values["evidence"] = {**values["evidence"], **verification}
        for k, v in values.items():
            setattr(sw, k, v)
        sw.inventory_collection_id = collection.id
        sw.technical_evidence_id = evidence.id if evidence else None
        sw.observed_at = collection.collected_at or now

    def retire(sw: AssetSoftware) -> None:
        sw.retired_at = now
        sw.retired_reason = "absent_from_complete_collection"
        flag_software_change(
            db,
            sw,
            None,
            {"retired": True, "collection_id": str(collection.id), "task_id": str(task.id)},
            reason="software_absent",
        )
        counts["retired"] += 1

    for key, versions in incoming.items():
        rows = existing.pop(key, [])
        by_version = {sw.version: sw for sw in rows}
        new_versions = [v for v in versions if v not in by_version]
        old_rows = [sw for sw in rows if sw.version not in versions]
        for v, p in versions.items():
            if v in by_version:
                refresh(by_version[v], p)
                counts["unchanged"] += 1
        if len(new_versions) == 1 and len(old_rows) == 1:
            sw, p = old_rows[0], versions[new_versions[0]]
            previous = sw.version
            refresh(sw, p)
            if sw.verified_at is not None:
                # The verified statement no longer describes what is installed.
                sw.verified_at = None
                sw.verified_by_user_id = None
                sw.evidence = {
                    k: v for k, v in sw.evidence.items() if k not in ("version_verified",)
                }
            flag_software_change(
                db,
                sw,
                None,
                {
                    "previous": {"version": previous},
                    "current": {"version": sw.version},
                    "collection_id": str(collection.id),
                    "task_id": str(task.id),
                },
            )
            counts["updated"] += 1
            continue
        for v in new_versions:
            sw = AssetSoftware(
                organization_id=task.client_organization_id,
                asset_id=task.asset_id,
                source=SoftwareSource.AGENT_COLLECTED,
                cpe_verified=False,
                created_by_user_id=None,
            )
            refresh(sw, versions[v])
            db.add(sw)
            counts["created"] += 1
        if complete:
            for sw in old_rows:
                retire(sw)
    if complete:
        for rows in existing.values():
            for sw in rows:
                retire(sw)
    collection.created_count = counts["created"]
    collection.updated_count = counts["updated"]
    collection.unchanged_count = counts["unchanged"]
    collection.retired_count = counts["retired"]
