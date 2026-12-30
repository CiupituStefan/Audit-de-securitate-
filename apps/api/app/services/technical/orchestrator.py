"""Cloud Audit Orchestrator and secure task queue (Sprint 04).

Life cycle of a technical task::

    create (user)  --gate[create]-->  QUEUED
    claim  (executor, mTLS) --gate[claim]--> CLAIMED  (envelope signed for this executor)
    start  (executor) --gate[start]--> RUNNING        (last go/no-go before any packet)
    progress (executor) --gate[progress]--> continue | stop
    result (executor) --> COMPLETED | PARTIAL | FAILED   (evidence stored, findings normalised)

Any gate denial turns the task into ``BLOCKED``; an emergency or user stop into
``STOPPED``. Neither ever goes back to the queue. The queue lives in PostgreSQL; the
executors only reach it through the authenticated agent API, never directly, and the
browser can only *request* a task for a profile (it never supplies commands).
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from fastapi import status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core import task_signing
from app.core.audit_domain import TERMINAL_STATUSES
from app.core.config import get_settings
from app.core.context import RequestContext
from app.core.errors import AppError, not_found
from app.core.technical import (
    LIVE_TASK_STATUSES,
    MULTI_PART_OPERATIONS,
    TERMINAL_TASK_STATUSES,
    CheckOutcome,
    ExecutionLocation,
    ExecutorKind,
    ScanProfile,
    StopScope,
    TaskStatus,
    get_profile,
    halt_state,
)
from app.db.base import utcnow
from app.models import (
    Agent,
    Asset,
    Audit,
    AuditScopeVersion,
    EmergencyStop,
    TechnicalEvidence,
    TechnicalTask,
    TechnicalTaskEvent,
)
from app.services import ownership, testing_gate
from app.services.audit import record_event
from app.services.storage import StorageError, get_document_store, new_key
from app.services.technical import findings as findings_engine
from app.services.technical import netpolicy
from app.services.vuln import inventory as vuln_inventory

MAX_ATTEMPTS = 3
MAX_RESULTS_PER_TASK = 300
MAX_RAW_BYTES = 2 * 1024 * 1024


def _event(
    task: TechnicalTask,
    kind: str,
    *,
    actor_user_id: uuid.UUID | None = None,
    executor_id: uuid.UUID | None = None,
    **details: Any,
) -> None:
    task.events.append(
        TechnicalTaskEvent(
            kind=kind,
            actor_user_id=actor_user_id,
            executor_id=executor_id,
            details={k: v for k, v in details.items() if v is not None},
        )
    )


def _execution(
    task: TechnicalTask, phase: testing_gate.Phase, executor: Agent | None
) -> testing_gate.ExecutionRequest:
    return testing_gate.ExecutionRequest(
        phase=phase,
        profile_key=task.profile_key,
        profile_version=task.profile_version,
        location=task.location,
        requester_id=task.requested_by_user_id,
        executor=executor,
        task=task,
        target_network=task.target_network,
    )


# ---------------------------------------------------------------------------
# Creation (browser -> API, user authenticated)
# ---------------------------------------------------------------------------


def create_task(
    db: Session,
    ctx: RequestContext,
    *,
    audit: Audit,
    requester_id: uuid.UUID,
    profile_key: str,
    location: ExecutionLocation,
    asset_id: uuid.UUID | None,
    target_network: str | None,
    agent_id: uuid.UUID | None,
) -> TechnicalTask:
    profile = get_profile(profile_key)
    if profile is None:
        raise AppError("technical.profile_unknown", status.HTTP_422_UNPROCESSABLE_CONTENT)
    asset: Asset | None = None
    if asset_id is not None:
        asset = db.scalar(
            select(Asset).where(
                Asset.id == asset_id, Asset.organization_id == audit.client_organization_id
            )
        )
        if asset is None:
            raise not_found()
    agent: Agent | None = None
    if location == ExecutionLocation.AGENT:
        if agent_id is None:
            raise AppError("technical.agent_required", status.HTTP_422_UNPROCESSABLE_CONTENT)
        # Only agents of the audited client organisation are visible here.
        agent = db.scalar(
            select(Agent).where(
                Agent.id == agent_id,
                Agent.kind == ExecutorKind.AGENT,
                Agent.organization_id == audit.client_organization_id,
            )
        )
        if agent is None:
            raise not_found()
    elif agent_id is not None:
        raise AppError("technical.agent_not_allowed", status.HTTP_422_UNPROCESSABLE_CONTENT)

    execution = testing_gate.ExecutionRequest(
        phase="create",
        profile_key=profile.key,
        profile_version=profile.version,
        location=location,
        requester_id=requester_id,
        executor=agent,
        target_network=target_network.strip() if target_network else None,
    )
    result = testing_gate.require_active_testing_allowed(db, audit, asset, execution, ctx=ctx)
    assert result.scope_version_id is not None and result.authorization_id is not None
    authorization = testing_gate.active_authorization(
        db, audit, testing_gate.approved_scope(db, audit.id)
    )
    assert authorization is not None
    task = TechnicalTask(
        audit_id=audit.id,
        client_organization_id=audit.client_organization_id,
        provider_organization_id=audit.provider_organization_id,
        asset_id=asset.id if asset else None,
        target_network=execution.target_network,
        profile_key=profile.key,
        profile_version=profile.version,
        location=location,
        executor_id=agent.id if agent else None,
        scope_version_id=result.scope_version_id,
        authorization_id=result.authorization_id,
        requested_by_user_id=requester_id,
        status=TaskStatus.QUEUED,
        expires_at=testing_gate.task_expiry(authorization.valid_until),
        block_reasons=[],
        result_summary={},
    )
    db.add(task)
    db.flush()
    _event(task, "created", actor_user_id=requester_id, profile=profile.ref)
    record_event(
        db,
        action="technical.task_create",
        outcome="success",
        ctx=ctx,
        actor_user_id=requester_id,
        organization_id=audit.provider_organization_id,
        target_type="technical_task",
        target_id=task.id,
        details={
            "audit_id": str(audit.id),
            "profile": profile.ref,
            "location": location.value,
            "asset_id": str(asset.id) if asset else None,
            "target_network": task.target_network,
            "executor_id": str(agent.id) if agent else None,
        },
    )
    return task


# ---------------------------------------------------------------------------
# Envelope
# ---------------------------------------------------------------------------


def _epoch(value: datetime) -> int:
    return int(value.timestamp())


def _ip_networks(entries: list[str]) -> list[str]:
    out: list[str] = []
    for e in entries:
        try:
            out.append(str(ipaddress.ip_network(e.strip(), strict=False)))
        except ValueError:
            continue
    return out


def build_payload(
    db: Session,
    task: TechnicalTask,
    audit: Audit,
    executor: Agent,
    profile: ScanProfile,
    *,
    nonce: str,
    execution_id: uuid.UUID,
    now: datetime,
) -> dict[str, Any]:
    """The exact, minimal instruction set signed for one executor."""
    scope = db.get(AuditScopeVersion, task.scope_version_id)
    assert scope is not None
    targets: list[dict[str, Any]] = []
    if task.asset_id is not None:
        asset = db.get(Asset, task.asset_id)
        assert asset is not None
        targets.append(
            {"asset_id": str(asset.id), "hostname": asset.hostname, "ip": asset.ip_address}
        )
    allowed: list[str] = []
    if task.location == ExecutionLocation.AGENT:
        # Local agents may only connect inside approved *and* client-attested networks.
        attested = ownership.confirmed_networks(db, audit.client_organization_id)
        for net_s in _ip_networks(scope.networks):
            net = ipaddress.ip_network(net_s)
            for att in attested:
                if net.version == att.version and (
                    net.subnet_of(att)  # type: ignore[arg-type]
                    or att.subnet_of(net)  # type: ignore[arg-type]
                ):
                    allowed.append(str(net if net.subnet_of(att) else att))  # type: ignore[arg-type]
        allowed = sorted(set(allowed))
    lease_end = min(task.expires_at, now + timedelta(seconds=profile.limits.timeout_seconds * 2))
    return {
        "iss": task_signing.ISSUER,
        "task_id": str(task.id),
        "execution_id": str(execution_id),
        "nonce": nonce,
        "organization_id": str(audit.client_organization_id),
        "provider_organization_id": str(audit.provider_organization_id),
        "audit_id": str(audit.id),
        "executor_id": str(executor.id),
        "executor_kind": executor.kind.value,
        "location": task.location.value,
        "profile": {
            "key": profile.key,
            "version": profile.version,
            "operations": [op.value for op in profile.operations],
        },
        "limits": profile.limits.as_dict(),
        "targets": targets,
        "network": (
            {"cidr": task.target_network, "exclusions": _ip_networks(scope.exclusions)}
            if task.target_network
            else None
        ),
        "allowed_networks": allowed,
        "excluded_networks": _ip_networks(scope.exclusions),
        "excluded_hostnames": [e for e in scope.exclusions if not _ip_networks([e])],
        "scope_version_id": str(task.scope_version_id),
        "authorization_id": str(task.authorization_id),
        "requested_by": str(task.requested_by_user_id) if task.requested_by_user_id else None,
        "issued_at": _epoch(now),
        "not_after": _epoch(lease_end),
    }


# ---------------------------------------------------------------------------
# Executor side (agent API, mTLS + signed requests)
# ---------------------------------------------------------------------------


def _block(task: TechnicalTask, failed: list[str], executor: Agent | None, phase: str) -> None:
    task.status = TaskStatus.BLOCKED
    task.block_reasons = failed
    task.finished_at = utcnow()
    task.lease_expires_at = None
    _event(
        task,
        "blocked",
        executor_id=executor.id if executor else None,
        phase=phase,
        failed_checks=failed,
    )


def _queue_filter(executor: Agent) -> Any:
    if executor.kind == ExecutorKind.CLOUD:
        return (TechnicalTask.location == ExecutionLocation.CLOUD) & or_(
            TechnicalTask.executor_id.is_(None), TechnicalTask.executor_id == executor.id
        )
    return (TechnicalTask.location == ExecutionLocation.AGENT) & (
        TechnicalTask.executor_id == executor.id
    )


def claim_next(db: Session, executor: Agent, ctx: RequestContext) -> TechnicalTask | None:
    """Deliver the next executable task to ``executor``, signed for it alone."""
    now = utcnow()
    expire_due(db, now=now)
    candidates = list(
        db.scalars(
            select(TechnicalTask)
            .where(TechnicalTask.status == TaskStatus.QUEUED, _queue_filter(executor))
            .order_by(TechnicalTask.created_at)
            .limit(5)
            .with_for_update(skip_locked=True)
        )
    )
    for task in candidates:
        audit = db.get(Audit, task.audit_id)
        assert audit is not None
        asset = db.get(Asset, task.asset_id) if task.asset_id else None
        result = testing_gate.require_active_testing_allowed(
            db, audit, asset, _execution(task, "claim", executor), ctx=ctx, raise_on_denial=False
        )
        if not result.allowed:
            _block(task, result.failed, executor, "claim")
            db.commit()
            continue
        profile = get_profile(task.profile_key, task.profile_version)
        assert profile is not None
        nonce = task_signing.new_nonce()
        execution_id = uuid.uuid4()
        payload = build_payload(
            db, task, audit, executor, profile, nonce=nonce, execution_id=execution_id, now=now
        )
        task.envelope = task_signing.sign_payload(payload)
        task.payload_sha256 = task_signing.payload_sha256(payload)
        task.nonce = nonce
        task.execution_id = execution_id
        task.executor_id = executor.id
        task.status = TaskStatus.CLAIMED
        task.claimed_at = now
        task.attempts += 1
        task.lease_expires_at = now + timedelta(seconds=get_settings().task_lease_seconds)
        # The envelope is signed at claim: the signing facts travel with the "claimed"
        # event (one event per lifecycle step; the kinds are a stable contract).
        _event(
            task,
            "claimed",
            executor_id=executor.id,
            execution_id=str(execution_id),
            signing_key_id=task.envelope["key_id"],
            payload_sha256=task.payload_sha256,
            not_after=payload["not_after"],
        )
        record_event(
            db,
            action="technical.task_claim",
            outcome="success",
            ctx=ctx,
            organization_id=task.provider_organization_id,
            target_type="technical_task",
            target_id=task.id,
            details={
                "audit_id": str(task.audit_id),
                "executor_id": str(executor.id),
                "execution_id": str(execution_id),
                "attempt": task.attempts,
                # Signature metadata only: the envelope itself stays on the task row.
                "signing_key_id": task.envelope["key_id"],
                "payload_sha256": task.payload_sha256,
                "not_after": payload["not_after"],
            },
        )
        db.commit()
        return task
    return None


def _owned_task(db: Session, executor: Agent, task_id: uuid.UUID) -> TechnicalTask:
    """A task delivered to this executor; anything else is reported as missing."""
    task = db.scalar(
        select(TechnicalTask)
        .where(TechnicalTask.id == task_id, TechnicalTask.executor_id == executor.id)
        .with_for_update()
    )
    if task is None:
        raise not_found()
    if (
        executor.kind == ExecutorKind.AGENT
        and task.client_organization_id != executor.organization_id
    ):
        raise not_found()
    return task


@dataclass
class Decision:
    go: bool
    status: TaskStatus
    reasons: list[str]


def start_task(
    db: Session, executor: Agent, task_id: uuid.UUID, execution_id: uuid.UUID, ctx: RequestContext
) -> Decision:
    """Last go/no-go before the executor touches the target."""
    task = _owned_task(db, executor, task_id)
    if task.execution_id != execution_id:
        raise AppError("technical.execution_mismatch", status.HTTP_409_CONFLICT)
    if task.status != TaskStatus.CLAIMED:
        return Decision(False, task.status, list(task.block_reasons))
    audit = db.get(Audit, task.audit_id)
    assert audit is not None
    asset = db.get(Asset, task.asset_id) if task.asset_id else None
    result = testing_gate.require_active_testing_allowed(
        db, audit, asset, _execution(task, "start", executor), ctx=ctx, raise_on_denial=False
    )
    if not result.allowed:
        _block(task, result.failed, executor, "start")
        db.commit()
        return Decision(False, task.status, result.failed)
    now = utcnow()
    task.status = TaskStatus.RUNNING
    task.started_at = now
    task.lease_expires_at = now + timedelta(seconds=get_settings().task_lease_seconds)
    _event(task, "started", executor_id=executor.id)
    record_event(
        db,
        action="technical.task_start",
        outcome="success",
        ctx=ctx,
        organization_id=task.provider_organization_id,
        target_type="technical_task",
        target_id=task.id,
        details={
            "audit_id": str(task.audit_id),
            "executor_id": str(executor.id),
            "execution_id": str(execution_id),
            "profile": task.profile_key,
        },
    )
    db.commit()
    return Decision(True, task.status, [])


def report_progress(
    db: Session,
    executor: Agent,
    task_id: uuid.UUID,
    execution_id: uuid.UUID,
    progress: int,
    ctx: RequestContext,
) -> Decision:
    """Heartbeat of a running task; answers ``stop`` as soon as it may not continue."""
    task = _owned_task(db, executor, task_id)
    if task.execution_id != execution_id:
        raise AppError("technical.execution_mismatch", status.HTTP_409_CONFLICT)
    if task.status != TaskStatus.RUNNING:
        return Decision(False, task.status, list(task.block_reasons))
    audit = db.get(Audit, task.audit_id)
    assert audit is not None
    asset = db.get(Asset, task.asset_id) if task.asset_id else None
    result = testing_gate.require_active_testing_allowed(
        db, audit, asset, _execution(task, "progress", executor), ctx=ctx, raise_on_denial=False
    )
    if not result.allowed:
        if {"no_emergency_stop", "organizations_active"} & set(result.failed):
            task.status = TaskStatus.STOPPED
            task.stopped_at = utcnow()
            task.finished_at = task.stopped_at
            task.block_reasons = result.failed
            _event(task, "stopped", executor_id=executor.id, failed_checks=result.failed)
        else:
            _block(task, result.failed, executor, "progress")
        db.commit()
        return Decision(False, task.status, result.failed)
    task.progress = max(0, min(100, progress))
    task.lease_expires_at = utcnow() + timedelta(seconds=get_settings().task_lease_seconds)
    db.commit()
    return Decision(True, task.status, [])


@dataclass
class CheckResult:
    operation: str
    target: str
    outcome: CheckOutcome
    collected_at: datetime
    scanner_name: str
    scanner_version: str
    raw: dict[str, Any]
    raw_sha256: str
    error_code: str | None


def _allowed_targets(db: Session, task: TechnicalTask) -> tuple[set[str], str | None]:
    names: set[str] = set()
    if task.asset_id is not None:
        asset = db.get(Asset, task.asset_id)
        if asset is not None:
            names.update(v.lower() for v in (asset.hostname, asset.ip_address) if v)
    return names, task.target_network


def _target_ok(target: str, names: set[str], network: str | None) -> bool:
    t = target.strip().lower()
    if network:
        if t == network.lower():
            return True
        addr = netpolicy.parse_ip(t)
        net = ipaddress.ip_network(network, strict=False)
        return addr is not None and addr.version == net.version and addr in net
    return t in names


def submit_results(
    db: Session,
    executor: Agent,
    task_id: uuid.UUID,
    execution_id: uuid.UUID,
    results: list[CheckResult],
    ctx: RequestContext,
    *,
    termination: dict[str, Any] | None = None,
) -> TechnicalTask:
    """Store evidence for each check, normalise findings, close the task.

    ``termination`` is the executor's own account of how its work ended (cancel
    requested? did the worker really stop?). A task the executor cancelled itself
    (deadline, platform unreachable) is interrupted even if the platform still saw it
    RUNNING: its data is never complete evidence either.
    """
    task = _owned_task(db, executor, task_id)
    if task.execution_id != execution_id:
        raise AppError("technical.execution_mismatch", status.HTTP_409_CONFLICT)
    if task.started_at is None or task.status not in (
        TaskStatus.RUNNING,
        TaskStatus.STOPPED,
        TaskStatus.BLOCKED,
    ):
        raise AppError("technical.task_not_running", status.HTTP_409_CONFLICT)
    if task.result_summary.get("submitted"):
        raise AppError("technical.results_already_submitted", status.HTTP_409_CONFLICT)
    if len(results) > MAX_RESULTS_PER_TASK:
        raise AppError("technical.too_many_results", status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)
    profile = get_profile(task.profile_key, task.profile_version)
    assert profile is not None
    allowed_ops = {op.value for op in profile.operations}
    names, network = _allowed_targets(db, task)
    # One result per (operation, target), except the batches of a multi-part check.
    parts: dict[tuple[str, str], int] = {}
    multi_part = {op.value for op in profile.operations if op in MULTI_PART_OPERATIONS}
    for r in results:
        result_key = (r.operation, r.target.strip().lower())
        parts[result_key] = parts.get(result_key, 0) + 1
        if parts[result_key] > 1 and r.operation not in multi_part:
            raise AppError("technical.duplicate_result", status.HTTP_422_UNPROCESSABLE_CONTENT)
    for r in results:
        if r.operation not in allowed_ops:
            raise AppError(
                "technical.operation_not_in_profile", status.HTTP_422_UNPROCESSABLE_CONTENT
            )
        if not _target_ok(r.target, names, network):
            raise AppError("technical.target_not_in_task", status.HTTP_422_UNPROCESSABLE_CONTENT)
        canonical = task_signing.canonical_json(r.raw)
        if len(canonical) > MAX_RAW_BYTES:
            raise AppError("technical.result_too_large", status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)
        if task_signing.sha256_hex(canonical) != r.raw_sha256:
            raise AppError("technical.result_integrity", status.HTTP_422_UNPROCESSABLE_CONTENT)

    # The audit may have ended while the executor worked. The evidence is kept, but it no
    # longer changes the audit: like a stopped task, it creates and reopens no finding.
    audit = db.scalar(
        select(Audit)
        .where(Audit.id == task.audit_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    assert audit is not None
    if audit.status in TERMINAL_STATUSES and task.status == TaskStatus.RUNNING:
        _block(task, ["audit_closed"], executor, "results")
    executor_cancelled = bool(termination and termination.get("cancel_requested"))
    interrupted = task.status != TaskStatus.RUNNING or executor_cancelled
    store = get_document_store()
    now = utcnow()
    stored: list[tuple[TechnicalEvidence, dict[str, Any]]] = []
    written: list[str] = []
    seen: dict[tuple[str, str], int] = {}
    try:
        for r in results:
            part_key = (r.operation, r.target.strip().lower())
            seen[part_key] = seen.get(part_key, 0) + 1
            canonical = task_signing.canonical_json(r.raw)
            outcome = r.outcome
            # Data gathered by an interrupted task is never complete evidence.
            if interrupted and outcome == CheckOutcome.SUCCESS:
                outcome = CheckOutcome.INCOMPLETE
            key = new_key(task.client_organization_id, "evidence", str(task.audit_id), str(task.id))
            store.put(task.client_organization_id, key, canonical)
            written.append(key)
            ev = TechnicalEvidence(
                audit_id=task.audit_id,
                organization_id=task.client_organization_id,
                asset_id=task.asset_id,
                task_id=task.id,
                source=task.location,
                check_type=r.operation,
                target=r.target.strip()[:300],
                part=seen[part_key],
                collected_at=r.collected_at,
                received_at=now,
                scanner_name=r.scanner_name[:60],
                scanner_version=r.scanner_version[:60],
                executor_id=executor.id,
                profile_key=task.profile_key,
                profile_version=task.profile_version,
                outcome=outcome,
                sha256=task_signing.sha256_hex(canonical),
                # The platform minimum, as for every other stored file (Sprint 12).
                retain_until=now + timedelta(days=get_settings().document_retention_days),
                size_bytes=len(canonical),
                storage_key=key,
                error_code=r.error_code[:80] if r.error_code else None,
                provenance={
                    "executor_id": str(executor.id),
                    "executor_kind": executor.kind.value,
                    "executor_version": executor.version,
                    "execution_id": str(execution_id),
                    "task_nonce": task.nonce,
                    "envelope_sha256": task.payload_sha256,
                    "reported_outcome": r.outcome.value,
                    "received_from": ctx.ip_address,
                    "canonicalization": "json-sorted-keys-compact-utf8",
                },
            )
            db.add(ev)
            stored.append((ev, r.raw))
    except StorageError as exc:
        db.rollback()
        # Nothing is recorded; the executor may retry within its lease.
        raise AppError(
            "technical.evidence_storage_unavailable", status.HTTP_503_SERVICE_UNAVAILABLE
        ) from exc
    db.flush()
    finding_ids: set[uuid.UUID] = set()
    for ev, raw in stored:
        for f in findings_engine.normalize(db, ev, raw, now=now):
            db.flush()
            finding_ids.add(f.id)
    # Sprint 05.1: a software inventory task feeds the asset's collected software.
    inventory_collection = vuln_inventory.ingest(
        db, task, executor, stored, interrupted=interrupted
    )
    outcomes = [ev.outcome for ev, _ in stored]
    counts = {o.value: outcomes.count(o) for o in CheckOutcome if o in outcomes}
    if task.status == TaskStatus.RUNNING and executor_cancelled:
        # Cancelled by the executor itself (deadline / platform unreachable).
        assert termination is not None
        task.status = TaskStatus.PARTIAL if stored else TaskStatus.FAILED
        task.finished_at = now
        task.block_reasons = [f"executor_{termination.get('reason') or 'cancelled'}"]
    elif not interrupted:
        complete = {CheckOutcome.SUCCESS, CheckOutcome.FAILED}
        if outcomes and all(o in complete for o in outcomes):
            task.status = TaskStatus.COMPLETED
        elif any(o in complete for o in outcomes):
            task.status = TaskStatus.PARTIAL
        else:
            task.status = TaskStatus.FAILED
        task.finished_at = now
        task.progress = 100
    task.lease_expires_at = None
    task.result_summary = {
        "submitted": True,
        "evidence": len(stored),
        "outcomes": counts,
        "findings": len(finding_ids),
        "interrupted": interrupted,
    }
    if inventory_collection is not None:
        task.result_summary["inventory"] = {
            "collection_id": str(inventory_collection.id),
            "status": inventory_collection.status,
            "packages": inventory_collection.received_packages,
        }
    if termination is not None:
        task.result_summary["termination"] = termination
    _event(task, "results", executor_id=executor.id, evidence=len(stored), outcomes=counts)
    record_event(
        db,
        action="technical.task_result",
        outcome="success",
        ctx=ctx,
        organization_id=task.provider_organization_id,
        target_type="technical_task",
        target_id=task.id,
        details={
            "audit_id": str(task.audit_id),
            "executor_id": str(executor.id),
            "execution_id": str(execution_id),
            "status": task.status.value,
            "outcomes": counts,
            "findings": len(finding_ids),
            "interrupted": interrupted,
            "evidence_ids": [str(ev.id) for ev, _ in stored][:300],
            # Error codes only (stable identifiers); raw output stays in the evidence.
            "error_codes": sorted({ev.error_code for ev, _ in stored if ev.error_code})[:50],
        },
    )
    if interrupted:
        worker_stopped = bool(termination and termination.get("worker_stopped"))
        # The stop is only *confirmed* when the executor says its worker returned.
        _event(
            task,
            "halt_confirmed" if worker_stopped else "halt_unconfirmed",
            executor_id=executor.id,
            reason=(termination or {}).get("reason"),
            stop_latency_ms=(termination or {}).get("stop_latency_ms"),
        )
        record_event(
            db,
            action="technical.task_halt",
            outcome="success" if worker_stopped else "failure",
            ctx=ctx,
            organization_id=task.provider_organization_id,
            target_type="technical_task",
            target_id=task.id,
            details={
                "audit_id": str(task.audit_id),
                "executor_id": str(executor.id),
                "execution_id": str(execution_id),
                "status": task.status.value,
                "termination": termination,
                "halt_state": halt_state(task.status, task.started_at, task.result_summary).value,
            },
        )
    db.commit()
    return task


# ---------------------------------------------------------------------------
# Stops
# ---------------------------------------------------------------------------


def _stop_live(db: Session, tasks: list[TechnicalTask], stop: EmergencyStop) -> int:
    n = 0
    for task in tasks:
        if task.status in TERMINAL_TASK_STATUSES:
            continue
        task.status = TaskStatus.STOPPED
        task.stopped_at = stop.created_at
        task.finished_at = stop.created_at
        task.stopped_by_user_id = stop.created_by_user_id
        task.stop_reason = stop.reason
        task.lease_expires_at = None
        _event(
            task,
            "stopped",
            actor_user_id=stop.created_by_user_id,
            stop_id=str(stop.id),
            scope=stop.scope.value,
        )
        n += 1
    return n


def apply_stop(db: Session, stop: EmergencyStop) -> int:
    """Stop every live task the emergency stop covers. Returns how many were stopped."""
    stmt = select(TechnicalTask).where(TechnicalTask.status.in_(LIVE_TASK_STATUSES))
    if stop.scope == StopScope.TASK:
        stmt = stmt.where(TechnicalTask.id == stop.target_id)
    elif stop.scope == StopScope.AUDIT:
        stmt = stmt.where(TechnicalTask.audit_id == stop.target_id)
    elif stop.scope == StopScope.AGENT:
        stmt = stmt.where(TechnicalTask.executor_id == stop.target_id)
    elif stop.scope == StopScope.ORGANIZATION:
        stmt = stmt.where(
            or_(
                TechnicalTask.client_organization_id == stop.target_id,
                TechnicalTask.provider_organization_id == stop.target_id,
            )
        )
    return _stop_live(db, list(db.scalars(stmt.with_for_update())), stop)


def stop_for_organization(
    db: Session, organization_id: uuid.UUID, *, actor_user_id: uuid.UUID, reason: str
) -> int:
    """Stop every live task of an organisation that is being deactivated (R98). No
    emergency stop is left behind: the gate refuses its tasks while it is inactive, and
    after a reactivation tests are requested again, never resumed."""
    now = utcnow()
    tasks = db.scalars(
        select(TechnicalTask)
        .where(
            TechnicalTask.status.in_(LIVE_TASK_STATUSES),
            or_(
                TechnicalTask.client_organization_id == organization_id,
                TechnicalTask.provider_organization_id == organization_id,
            ),
        )
        .order_by(TechnicalTask.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    for task in tasks:
        task.status = TaskStatus.STOPPED
        task.stopped_at = task.finished_at = now
        task.stopped_by_user_id = actor_user_id
        task.stop_reason = reason
        task.lease_expires_at = None
        _event(
            task,
            "stopped",
            actor_user_id=actor_user_id,
            cause="organization_deactivated",
            organization_id=str(organization_id),
        )
    return len(tasks)


def stopped_organizations(db: Session, stop: EmergencyStop) -> set[uuid.UUID]:
    """Whose tests a stop stops. A platform-wide one names nobody: it is about all."""
    if stop.target_id is None:
        return set()
    if stop.scope == StopScope.ORGANIZATION:
        return {stop.target_id}
    if stop.scope == StopScope.AGENT:
        agent = db.get(Agent, stop.target_id)
        return {agent.organization_id} if agent and agent.organization_id else set()
    audit_id: uuid.UUID | None = stop.target_id
    if stop.scope == StopScope.TASK:
        task = db.get(TechnicalTask, stop.target_id)
        audit_id = task.audit_id if task else None
    audit = db.get(Audit, audit_id) if audit_id else None
    return {audit.client_organization_id, audit.provider_organization_id} if audit else set()


def create_stop(
    db: Session,
    ctx: RequestContext,
    *,
    scope: StopScope,
    target_id: uuid.UUID | None,
    reason: str,
    actor_user_id: uuid.UUID,
    actor_organization_id: uuid.UUID | None,
    audit_id: uuid.UUID | None = None,
) -> tuple[EmergencyStop, int]:
    stop = EmergencyStop(
        scope=scope,
        target_id=target_id,
        reason=reason,
        created_by_user_id=actor_user_id,
        actor_organization_id=actor_organization_id,
        created_at=utcnow(),
    )
    db.add(stop)
    db.flush()
    stopped = apply_stop(db, stop)
    record_event(
        db,
        action="technical.emergency_stop",
        outcome="success",
        ctx=ctx,
        actor_user_id=actor_user_id,
        organization_id=actor_organization_id,
        target_type=f"stop_{scope.value}",
        target_id=target_id,
        details={
            "stop_id": str(stop.id),
            "scope": scope.value,
            "reason": reason,
            "stopped_tasks": stopped,
            "audit_id": str(audit_id) if audit_id else None,
        },
        about=stopped_organizations(db, stop),
    )
    return stop, stopped


# ---------------------------------------------------------------------------
# Maintenance (Celery beat)
# ---------------------------------------------------------------------------


def expire_due(db: Session, *, now: datetime | None = None) -> int:
    """Expire unstarted tasks past their deadline, recycle lapsed leases (bounded),
    fail running tasks whose executor stopped reporting."""
    now = now or utcnow()
    changed = 0
    for task in db.scalars(
        select(TechnicalTask)
        .where(
            TechnicalTask.status.in_(LIVE_TASK_STATUSES),
            or_(TechnicalTask.expires_at <= now, TechnicalTask.lease_expires_at <= now),
        )
        .with_for_update(skip_locked=True)
    ):
        if task.status in (TaskStatus.QUEUED, TaskStatus.CLAIMED) and task.expires_at <= now:
            task.status = TaskStatus.EXPIRED
            task.finished_at = now
            task.lease_expires_at = None
            _event(task, "expired")
        elif task.status == TaskStatus.CLAIMED:
            if task.attempts >= MAX_ATTEMPTS:
                task.status = TaskStatus.FAILED
                task.finished_at = now
                task.block_reasons = ["delivery_attempts_exhausted"]
                _event(task, "failed", reason="delivery_attempts_exhausted")
            else:
                # Never started: a fresh envelope (new nonce) is signed at the next claim.
                task.status = TaskStatus.QUEUED
                if task.location == ExecutionLocation.CLOUD:
                    task.executor_id = None
                task.envelope = None
                task.nonce = None
                task.execution_id = None
                task.lease_expires_at = None
                _event(task, "requeued", reason="lease_expired")
        elif task.status == TaskStatus.RUNNING:
            task.status = TaskStatus.FAILED
            task.finished_at = now
            task.lease_expires_at = None
            task.block_reasons = ["executor_unresponsive"]
            _event(task, "failed", reason="executor_unresponsive")
        else:
            continue
        changed += 1
    db.flush()
    return changed


def purge_request_nonces(db: Session, *, now: datetime | None = None) -> int:
    from app.models import AgentRequestNonce

    now = now or utcnow()
    cutoff = now - timedelta(seconds=get_settings().agent_request_max_skew_seconds * 2)
    result = db.execute(
        AgentRequestNonce.__table__.delete().where(AgentRequestNonce.seen_at < cutoff)  # type: ignore[attr-defined]
    )
    return int(result.rowcount or 0)  # type: ignore[attr-defined]
