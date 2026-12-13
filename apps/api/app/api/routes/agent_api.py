"""Agent API (Sprint 04): the only interface between executors and the platform.

Reached exclusively through the mTLS agent gateway (see ``app.api.agent_auth`` and
``infra/agent-gateway``). Executors only make *outbound* HTTPS requests: they poll for
work, ask for a go/no-go before starting, report progress (and learn about stops) and
upload results. There is no endpoint that lets the platform push commands, open a
shell or run anything that is not an operation of a signed, versioned profile.
"""

from __future__ import annotations

import time
import uuid

from fastapi import APIRouter, Depends, status

from app.api.agent_auth import CurrentAgent, require_gateway
from app.api.deps import DB, Ctx
from app.api.ratelimit import Limit, enforce
from app.core import task_signing
from app.core.config import get_settings
from app.core.errors import AppError
from app.schemas.technical import (
    AgentLogBatch,
    AgentLogResponse,
    CheckResultIn,
    ClaimResponse,
    DecisionResponse,
    EnrollRequest,
    EnrollResponse,
    ExecutionRef,
    HeartbeatRequest,
    HeartbeatResponse,
    ProgressRequest,
    RenewRequest,
    RenewResponse,
    ResultsRequest,
    ResultsResponse,
    UpdateInfo,
)
from app.services.technical import agent_logs, orchestrator, pki
from app.services.technical import agents as agent_svc
from app.services.technical.stops import active_stops

router = APIRouter(prefix="/agent", tags=["agent-api"])


@router.post(
    "/enroll",
    response_model=EnrollResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_gateway)],
)
def enroll(body: EnrollRequest, db: DB, ctx: Ctx) -> EnrollResponse:
    enforce(Limit.ENROLL, db, ctx, subject=None)
    agent, cert = agent_svc.enroll(
        db,
        ctx,
        token=body.token,
        csr_pem=body.csr_pem,
        hostname=body.hostname,
        os_info=body.os_info,
        version=body.version,
    )
    return EnrollResponse(
        agent_id=agent.id,
        kind=agent.kind,
        organization_id=agent.organization_id,
        certificate_pem=cert.pem,
        ca_certificate_pem=pki.ca_certificate_pem(),
        certificate_not_after=cert.not_after,
        task_signing_keys=task_signing.public_keys(),
        task_issuer=task_signing.ISSUER,
        allowed_profiles=agent.allowed_profiles,
        heartbeat_seconds=get_settings().agent_heartbeat_seconds,
    )


@router.post("/heartbeat", response_model=HeartbeatResponse)
def heartbeat(
    body: HeartbeatRequest, identity: CurrentAgent, db: DB, ctx: Ctx
) -> HeartbeatResponse:
    agent = identity.agent
    agent_svc.heartbeat(
        db,
        agent,
        ip=ctx.ip_address,
        version=body.version,
        hostname=body.hostname,
        os_info=body.os_info,
    )
    # Platform / organisation / agent level stops: the executor halts everything.
    stop_all = bool(
        active_stops(
            db,
            organization_ids=[agent.organization_id] if agent.organization_id else [],
            executor_id=agent.id,
        )
    )
    return HeartbeatResponse(
        status=agent.status,
        server_time=int(time.time()),
        allowed_profiles=agent.allowed_profiles,
        task_signing_keys=task_signing.public_keys(),
        certificate_not_after=agent.cert_not_after,
        stop_all=stop_all,
        log_forwarding=agent_logs.centralization_allowed(db, agent),
    )


@router.post("/logs", response_model=AgentLogResponse)
def upload_logs(body: AgentLogBatch, identity: CurrentAgent, db: DB) -> AgentLogResponse:
    """Sprint 06.4 (R10): the agent's own operational log, sent over its outbound
    channel when both the organisation and the agent's operator allow it."""
    agent = identity.agent
    if not agent_logs.centralization_allowed(db, agent):
        raise AppError("agent.logs_disabled", status.HTTP_403_FORBIDDEN)
    try:
        result = agent_logs.ingest(db, agent, body.events, body.dropped)
    except agent_logs.InvalidEventError:
        raise AppError("agent.log_invalid", status.HTTP_422_UNPROCESSABLE_CONTENT) from None
    db.commit()
    return AgentLogResponse(
        accepted=result.accepted, duplicates=result.duplicates, last_seq=result.last_seq
    )


@router.post("/tasks/claim", response_model=ClaimResponse)
def claim(identity: CurrentAgent, db: DB, ctx: Ctx) -> ClaimResponse:
    task = orchestrator.claim_next(db, identity.agent, ctx)
    return ClaimResponse(task=task.envelope if task else None)


@router.post("/tasks/{task_id}/start", response_model=DecisionResponse)
def start(
    task_id: uuid.UUID, body: ExecutionRef, identity: CurrentAgent, db: DB, ctx: Ctx
) -> DecisionResponse:
    d = orchestrator.start_task(db, identity.agent, task_id, body.execution_id, ctx)
    return DecisionResponse(go=d.go, status=d.status, reasons=d.reasons)


@router.post("/tasks/{task_id}/progress", response_model=DecisionResponse)
def progress(
    task_id: uuid.UUID, body: ProgressRequest, identity: CurrentAgent, db: DB, ctx: Ctx
) -> DecisionResponse:
    d = orchestrator.report_progress(
        db, identity.agent, task_id, body.execution_id, body.progress, ctx
    )
    return DecisionResponse(go=d.go, status=d.status, reasons=d.reasons)


def _to_result(r: CheckResultIn) -> orchestrator.CheckResult:
    return orchestrator.CheckResult(
        operation=r.operation,
        target=r.target,
        outcome=r.outcome,
        collected_at=r.collected_at,
        scanner_name=r.scanner_name,
        scanner_version=r.scanner_version,
        raw=r.raw,
        raw_sha256=r.raw_sha256,
        error_code=r.error_code,
    )


@router.post("/tasks/{task_id}/results", response_model=ResultsResponse)
def results(
    task_id: uuid.UUID, body: ResultsRequest, identity: CurrentAgent, db: DB, ctx: Ctx
) -> ResultsResponse:
    task = orchestrator.submit_results(
        db,
        identity.agent,
        task_id,
        body.execution_id,
        [_to_result(r) for r in body.results],
        ctx,
        termination=body.termination.model_dump() if body.termination else None,
    )
    return ResultsResponse(
        status=task.status,
        evidence=int(task.result_summary.get("evidence", 0)),
        findings=int(task.result_summary.get("findings", 0)),
    )


@router.post("/certificate/renew", response_model=RenewResponse)
def renew(body: RenewRequest, identity: CurrentAgent, db: DB, ctx: Ctx) -> RenewResponse:
    cert = agent_svc.renew_certificate(db, ctx, identity.agent, body.csr_pem)
    return RenewResponse(certificate_pem=cert.pem, certificate_not_after=cert.not_after)


@router.post("/updates/latest", response_model=UpdateInfo)
def latest_version(identity: CurrentAgent) -> UpdateInfo:
    del identity
    return UpdateInfo(
        latest_version=get_settings().agent_latest_version,
        instructions="Install the signed package published for this version (see docs/AGENT.md).",
    )
