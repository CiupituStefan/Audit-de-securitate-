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

import json
import time
import urllib.parse
import urllib.request
from typing import Any

from cyberaudit_agent.netguard import GuardError
from cyberaudit_agent.operations.base import (
    INCOMPLETE,
    SUCCESS,
    UNAVAILABLE,
    OpContext,
    OpResult,
)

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
    def __init__(self, base_url: str, api_key: str | None, timeout: float) -> None:
        parts = urllib.parse.urlsplit(base_url)
        if parts.hostname not in ("127.0.0.1", "localhost", "::1", "zap") or parts.scheme != "http":
            raise GuardError("zap_must_be_local")
        self.base = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        # Never go through an outbound proxy to reach the local daemon.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def call(self, endpoint: str, **params: str) -> dict[str, Any]:
        if endpoint not in ALLOWED_ENDPOINTS:
            raise GuardError("zap_endpoint_forbidden")
        query = urllib.parse.urlencode(params)
        request = urllib.request.Request(f"{self.base}/JSON/{endpoint}/?{query}")  # noqa: S310
        if self.api_key:
            request.add_header("X-ZAP-API-Key", self.api_key)
        with self._opener.open(request, timeout=self.timeout) as resp:
            data: dict[str, Any] = json.loads(resp.read(5_000_000))
            return data


def passive_scan(ctx: OpContext, host: str) -> OpResult:
    if not ctx.options.zap_url:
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
    zap = ZapClient(ctx.options.zap_url, ctx.options.zap_api_key, ctx.timeout())
    try:
        version = str(zap.call("core/view/version").get("version", "unknown"))
        zap.call("core/action/setMode", mode="safe")
        zap.call("core/action/accessUrl", url=url, followRedirects="false")
        while True:
            ctx.check()
            if int(zap.call("pscan/view/recordsToScan").get("recordsToScan", "0")) == 0:
                break
            time.sleep(1)
        alerts = zap.call("core/view/alerts", baseurl=url, start="0", count="500").get("alerts", [])
    except OSError as exc:
        return OpResult(
            "web.passive",
            host,
            UNAVAILABLE,
            {"host": host, "error": type(exc).__name__},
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
        "alerts": [
            {
                "plugin_id": str(a.get("pluginId", "")),
                "name": str(a.get("alert") or a.get("name", ""))[:300],
                "risk": a.get("risk"),
                "confidence": a.get("confidence"),
                "url": str(a.get("url", ""))[:500],
                "cwe_id": int(a.get("cweid") or 0),
                "wasc_id": int(a.get("wascid") or 0),
                "reference": str(a.get("reference", ""))[:2000],
            }
            for a in alerts[:500]
        ],
    }
    outcome = SUCCESS if before == after else INCOMPLETE
    return OpResult(
        "web.passive",
        host,
        outcome,
        raw,
        scanner_name="owasp-zap",
        scanner_version=version,
        error_code=None if outcome == SUCCESS else "address_changed",
    )
