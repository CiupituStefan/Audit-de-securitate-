"""Authentication of executors on the agent API (Sprint 04).

Agents never use cookies or user sessions. Each request must:

1. arrive through the agent gateway (nginx terminating mTLS with
   ``ssl_verify_client`` against the agent CA), proven by the gateway shared secret;
2. carry the client certificate forwarded by the gateway, which the API verifies
   **again** (CA signature, validity, EKU clientAuth, agent SAN) and matches against
   the agent's *current* certificate serial (revoked / renewed certificates fail);
3. be signed with the agent's private key over method, path, timestamp, nonce and
   body hash; the timestamp must be within the allowed skew and the nonce unused
   (stored per agent, so a captured request cannot be replayed).

Failures are written to the audit log and answered with a generic 401.
"""

from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass
from typing import Annotated
from urllib.parse import unquote

from fastapi import Depends, Request, status
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.api.deps import DB, Ctx
from app.api.ratelimit import Limit, enforce
from app.core.config import get_settings
from app.core.errors import AppError
from app.core.security import constant_time_equals
from app.core.technical import AgentStatus
from app.models import Agent, AgentRequestNonce, Organization
from app.services.audit import record_event
from app.services.technical import pki

GATEWAY_HEADER = "x-agent-gateway-secret"
CERT_HEADER = "x-client-cert"
TS_HEADER = "x-agent-timestamp"
NONCE_HEADER = "x-agent-nonce"
SIG_HEADER = "x-agent-signature"
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


@dataclass
class AgentIdentity:
    agent: Agent
    certificate: pki.AgentCertificate


def _fail(db: DB, ctx: Ctx, reason: str, agent_id: uuid.UUID | None = None) -> AppError:
    record_event(
        db,
        action="agent.auth",
        outcome="denied",
        ctx=ctx,
        target_type="agent",
        target_id=agent_id,
        details={"reason": reason},
        commit=True,
    )
    return AppError("agent.unauthorized", status.HTTP_401_UNAUTHORIZED)


def require_gateway(request: Request, db: DB, ctx: Ctx) -> None:
    """The request came through the mTLS agent gateway."""
    secret = get_settings().agent_gateway_secret.get_secret_value()
    presented = request.headers.get(GATEWAY_HEADER, "")
    if not presented or not constant_time_equals(presented, secret):
        db.rollback()
        raise _fail(db, ctx, "gateway_secret")


def _organization_active(db: DB, organization_id: uuid.UUID | None) -> bool:
    if organization_id is None:  # cloud executor of the platform
        return True
    return bool(db.scalar(select(Organization.is_active).where(Organization.id == organization_id)))


async def get_agent_identity(request: Request, db: DB, ctx: Ctx) -> AgentIdentity:
    require_gateway(request, db, ctx)
    raw_cert = request.headers.get(CERT_HEADER, "")
    if not raw_cert:
        raise _fail(db, ctx, "certificate_missing")
    try:
        cert = pki.verify_certificate(unquote(raw_cert))
    except pki.PkiError as exc:
        raise _fail(db, ctx, str(exc)) from None
    agent = db.scalar(select(Agent).where(Agent.id == cert.agent_id))
    if agent is None:
        raise _fail(db, ctx, "agent_unknown", cert.agent_id)
    if agent.status != AgentStatus.ACTIVE or agent.revoked_at is not None:
        raise _fail(db, ctx, "agent_revoked", agent.id)
    if not _organization_active(db, agent.organization_id):
        # R98: refused for as long as its organisation is deactivated; not revoked.
        raise _fail(db, ctx, "organization_inactive", agent.id)
    if agent.cert_serial is None or not constant_time_equals(agent.cert_serial, cert.serial):
        raise _fail(db, ctx, "certificate_superseded", agent.id)

    ts = request.headers.get(TS_HEADER, "")
    nonce = request.headers.get(NONCE_HEADER, "")
    signature = request.headers.get(SIG_HEADER, "")
    if not ts.isdigit() or not _NONCE_RE.match(nonce) or not signature:
        raise _fail(db, ctx, "signature_headers", agent.id)
    if abs(int(time.time()) - int(ts)) > get_settings().agent_request_max_skew_seconds:
        raise _fail(db, ctx, "timestamp_skew", agent.id)
    body = await request.body()
    path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    try:
        pki.verify_request_signature(
            cert.public_key, pki.request_message(request.method, path, ts, nonce, body), signature
        )
    except pki.PkiError:
        raise _fail(db, ctx, "request_signature_invalid", agent.id) from None
    inserted = db.execute(
        insert(AgentRequestNonce)
        .values(agent_id=agent.id, nonce=nonce)
        .on_conflict_do_nothing()
        .returning(AgentRequestNonce.nonce)
    ).first()
    if inserted is None:
        raise _fail(db, ctx, "replayed_nonce", agent.id)
    db.commit()
    enforce(Limit.AGENT, db, ctx, subject=f"agent:{agent.id}")
    return AgentIdentity(agent=agent, certificate=cert)


CurrentAgent = Annotated[AgentIdentity, Depends(get_agent_identity)]
GatewayOnly = Depends(require_gateway)
