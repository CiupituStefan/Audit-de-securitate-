"""web.passive via OWASP ZAP — passive analysis only.

The adapter talks to a dedicated, local ZAP daemon (API key protected) and uses only:

* ``core/action/setMode`` -> ``safe`` (ZAP refuses potentially dangerous operations);
* ``core/action/accessUrl`` for the single authorised URL (one ordinary request);
* ``pscan/view/recordsToScan`` to wait for the passive rules;
* ``core/view/alerts`` to read the passive alerts.

It never calls the spider, the AJAX spider, the active scanner, the fuzzer, scripts or
any other ZAP component; there is no way for a user to pass scripts or policies.
Residual risk (documented): ZAP resolves the host itself; the guard validates the
address before and after the request and the ZAP container must sit on an
egress-restricted network.
"""

from __future__ import annotations

import http.client
import json
import re
import time
import urllib.parse
from datetime import UTC, datetime
from typing import Any

from cyberaudit_agent.netguard import GuardError
from cyberaudit_agent.operations.base import (
    INCOMPLETE,
    SUCCESS,
    UNAVAILABLE,
    CancelScope,
    OpContext,
    OpResult,
)

MAX_ZAP_RESPONSE = 5_000_000
MAX_ALERTS = 500
# Values that must never be stored, even if a ZAP rule quotes them as evidence.
_SECRET_HEADER = re.compile(
    r"(?i)\b((?:set-)?cookie\s*:\s*[^=;\s]+=|authorization\s*:\s*\S+\s)[^;\r\n]*"
)


def redact(text: str) -> str:
    return _SECRET_HEADER.sub(lambda m: m.group(1) + "<redacted>", text)


ALLOWED_ENDPOINTS = frozenset(
    {
        "core/view/version",
        "core/action/setMode",
        "core/action/accessUrl",
        "pscan/view/recordsToScan",
        "core/view/alerts",
    }
)


class ZapClient:
    """Minimal client for the local ZAP API (direct connection, never via a proxy).

    Each call opens its own connection; when a ``CancelScope`` is given, the socket is
    registered so that a stop or timeout aborts a call that is waiting on ZAP.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str | None,
        timeout: float,
        scope: CancelScope | None = None,
    ) -> None:
        parts = urllib.parse.urlsplit(base_url)
        if parts.hostname not in ("127.0.0.1", "localhost", "::1", "zap") or parts.scheme != "http":
            raise GuardError("zap_must_be_local")
        self.host = parts.hostname
        self.port = parts.port or 8080
        self.api_key = api_key
        self.timeout = timeout
        self.scope = scope
        self.calls: list[str] = []  # endpoints used (recorded in the evidence)

    def call(self, endpoint: str, **params: str) -> dict[str, Any]:
        if endpoint not in ALLOWED_ENDPOINTS:
            raise GuardError("zap_endpoint_forbidden")
        query = urllib.parse.urlencode(params)
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["X-ZAP-API-Key"] = self.api_key
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            conn.connect()
            if self.scope is not None and conn.sock is not None:
                self.scope.add_socket(conn.sock)
            conn.request("GET", f"/JSON/{endpoint}/?{query}", headers=headers)
            resp = conn.getresponse()
            body = resp.read(MAX_ZAP_RESPONSE)
            if resp.status != 200:
                raise OSError(f"zap_http_{resp.status}")
        finally:
            if self.scope is not None and conn.sock is not None:
                self.scope.discard_socket(conn.sock)
            conn.close()
        self.calls.append(endpoint)
        data: dict[str, Any] = json.loads(body)
        return data


def passive_scan(ctx: OpContext, host: str) -> OpResult:
    # Sprint 05.1: ZAP is never called without its API key (the API must stay closed).
    if not ctx.options.zap_url or not ctx.options.zap_api_key:
        return OpResult(
            "web.passive",
            host,
            UNAVAILABLE,
            {"host": host},
            scanner_name="owasp-zap",
            scanner_version="not-configured",
            error_code="zap_not_configured",
        )
    ctx.check()
    before = ctx.guard.resolve(host)
    port = ctx.port(443)  # test port map only applies when CA_AGENT_ENVIRONMENT=test
    url = f"https://{host}/" if port == 443 else f"https://{host}:{port}/"
    zap = ZapClient(ctx.options.zap_url, ctx.options.zap_api_key, ctx.timeout(), ctx.scope)
    started = datetime.now(UTC).replace(microsecond=0).isoformat()
    try:
        version = str(zap.call("core/view/version").get("version", "unknown"))
        ctx.check()
        # "safe" mode: ZAP itself refuses every potentially dangerous operation.
        zap.call("core/action/setMode", mode="safe")
        ctx.check()
        zap.call("core/action/accessUrl", url=url, followRedirects="false")
        while True:
            ctx.check()  # stop, task deadline and the operation budget end the wait
            if int(zap.call("pscan/view/recordsToScan").get("recordsToScan", "0")) == 0:
                break
            time.sleep(1)
        ctx.check()
        alerts = zap.call("core/view/alerts", baseurl=url, start="0", count=str(MAX_ALERTS)).get(
            "alerts", []
        )
    except (OSError, http.client.HTTPException, ValueError) as exc:
        return OpResult(
            "web.passive",
            host,
            UNAVAILABLE,
            {"host": host, "url": url, "error": type(exc).__name__, "zap_calls": zap.calls},
            scanner_name="owasp-zap",
            scanner_version="unknown",
            error_code="zap_unavailable",
        )
    # Same validated address after the request (rebinding during the scan is flagged).
    ctx.guard.pinned.pop(host.lower(), None)
    after = ctx.guard.resolve(host)
    raw = {
        "url": url,
        "ip": str(before),
        "ip_after": str(after),
        "mode": "safe",
        "scan_type": "passive",
        "zap_version": version,
        "started_at": started,
        "finished_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "zap_calls": zap.calls,
        "alerts_truncated": len(alerts) > MAX_ALERTS,
        # Passive alerts as ZAP reported them (trimmed). They are *observations* for
        # human review: the platform never turns them into confirmed findings.
        "alerts": [
            {
                "plugin_id": str(a.get("pluginId", "")),
                "alert_ref": str(a.get("alertRef", ""))[:20],
                "name": str(a.get("alert") or a.get("name", ""))[:300],
                "risk": a.get("risk"),
                "confidence": a.get("confidence"),
                "url": str(a.get("url", ""))[:500],
                "method": str(a.get("method", ""))[:10],
                "param": str(a.get("param", ""))[:200],
                "evidence": redact(str(a.get("evidence", "")))[:500],
                "description": str(a.get("description", ""))[:1000],
                "solution": str(a.get("solution", ""))[:1000],
                "cwe_id": int(a.get("cweid") or 0),
                "wasc_id": int(a.get("wascid") or 0),
                "reference": str(a.get("reference", ""))[:2000],
                "zap_message_id": str(a.get("messageId", ""))[:20],
            }
            for a in alerts[:MAX_ALERTS]
        ],
    }
    outcome = SUCCESS if before == after else INCOMPLETE
    return OpResult(
        "web.passive",
        host,
        outcome,
        raw,
        scanner_name="owasp-zap",
        scanner_version=version[:60],
        error_code=None if outcome == SUCCESS else "address_changed",
    )
