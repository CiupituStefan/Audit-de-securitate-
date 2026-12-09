"""Real OWASP ZAP passive analysis against a local isolated target.

Runs only when a local ZAP daemon is provided (it is not started by the test):

    docker run -d --network host --add-host portal.acme.example:10.99.0.10 \
      ghcr.io/zaproxy/zaproxy:stable zap.sh -daemon -host 127.0.0.1 -port 8090 \
      -config api.key=<key> -config api.addrs.addr.name=127.0.0.1
    CA_TEST_ZAP_URL=http://127.0.0.1:8090 CA_TEST_ZAP_API_KEY=<key> pytest tests/test_zap.py

The daemon is driven only through the adapter's endpoint allowlist (safe mode, one
accessUrl, passive records, alerts): no spider, no active scan, no scripts.
"""

from __future__ import annotations

import dataclasses
import os

import pytest

from cyberaudit_agent.netguard import GuardError
from cyberaudit_agent.operations import zap_ops
from tests.targets import LocalDns, WebTarget, ensure_target_ip, self_signed
from tests.test_operations import HOST, ctx_for

ZAP_URL = os.environ.get("CA_TEST_ZAP_URL")
reason = ensure_target_ip() or (None if ZAP_URL else "CA_TEST_ZAP_URL not set (no local ZAP)")
pytestmark = pytest.mark.skipif(reason is not None, reason=reason or "")


def test_zap_passive_alerts_on_local_target() -> None:
    web = WebTarget(
        https_routes={
            "/": lambda h: (200, {"Content-Type": "text/html", "Server": "Apache/2.4.1"})
        },
        cert=self_signed([HOST], days=10),
    ).start()
    dns = LocalDns({HOST: {"A": ["10.99.0.10"]}}).start()
    try:
        ctx = ctx_for(web, dns)
        ctx.options = dataclasses.replace(
            ctx.options, zap_url=ZAP_URL, zap_api_key=os.environ.get("CA_TEST_ZAP_API_KEY")
        )
        r = zap_ops.passive_scan(ctx, HOST)
        assert r.outcome == "success", r.raw
        assert r.scanner_name == "owasp-zap" and r.scanner_version not in ("", "unknown")
        assert r.raw["mode"] == "safe" and r.raw["ip"] == r.raw["ip_after"] == "10.99.0.10"
        names = {a["name"] for a in r.raw["alerts"]}
        # Missing headers on the target are reported by ZAP's passive rules.
        assert any("Content Security Policy" in n for n in names), names
        # Exactly one request reached the target: no spidering, no active probing.
        assert [p for _, _, p in web.requests] == ["/"]
    finally:
        web.stop()
        dns.stop()


def test_zap_endpoint_allowlist_and_locality() -> None:
    zap = zap_ops.ZapClient(ZAP_URL or "", None, 5)
    for forbidden in ("ascan/action/scan", "spider/action/scan", "script/action/load"):
        with pytest.raises(GuardError, match="zap_endpoint_forbidden"):
            zap.call(forbidden)
    with pytest.raises(GuardError, match="zap_must_be_local"):
        zap_ops.ZapClient("http://zap.attacker.example:8090", None, 5)
