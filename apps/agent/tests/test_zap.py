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
import json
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


# ---------------------------------------------------------------------------
# Sprint 04.2 — more real cases, all against local controlled applications.
# Each case uses a fresh target port, so ZAP's alerts (filtered by base URL) never mix.
# ---------------------------------------------------------------------------

ALLOWED_SEQUENCE = [
    "core/view/version",
    "core/action/setMode",
    "core/action/accessUrl",
]


def _zap_ctx(web: WebTarget, dns: LocalDns, **limits: object):  # type: ignore[no-untyped-def]
    ctx = ctx_for(web, dns, **limits)
    ctx.options = dataclasses.replace(
        ctx.options, zap_url=ZAP_URL, zap_api_key=os.environ.get("CA_TEST_ZAP_API_KEY")
    )
    return ctx


def _scan(routes: dict, **limits: object):  # type: ignore[no-untyped-def,type-arg]
    web = WebTarget(https_routes=routes, cert=self_signed([HOST], days=30)).start()
    dns = LocalDns({HOST: {"A": ["10.99.0.10"]}}).start()
    try:
        ctx = _zap_ctx(web, dns, **limits)
        ctx.begin_operation("web.passive")
        return zap_ops.passive_scan(ctx, HOST), web
    finally:
        web.stop()
        dns.stop()


def _names(r) -> set[str]:  # type: ignore[no-untyped-def]
    return {a["name"] for a in r.raw["alerts"]}


def test_zap_reports_weak_https_configuration_with_provenance() -> None:
    """HTTPS app without HSTS and with a cookie lacking Secure/HttpOnly."""
    r, web = _scan(
        {
            "/": lambda h: (
                200,
                {"Content-Type": "text/html", "Set-Cookie": "session=abc123SECRET; Path=/"},
            )
        }
    )
    assert r.outcome == "success", r.raw
    names = _names(r)
    assert any("Strict-Transport-Security" in n for n in names), names
    assert any("HttpOnly" in n for n in names), names
    # Provenance of every alert: ZAP's own identifiers, never invented ones.
    for a in r.raw["alerts"]:
        assert a["plugin_id"].isdigit() and a["zap_message_id"].isdigit()
        assert a["url"].startswith(r.raw["url"])
    assert r.raw["scan_type"] == "passive" and r.raw["mode"] == "safe"
    assert r.raw["zap_version"] == r.scanner_version
    assert r.raw["started_at"] <= r.raw["finished_at"]
    # Only allowlisted, passive endpoints were used, in this order.
    calls = r.raw["zap_calls"]
    assert calls[:3] == ALLOWED_SEQUENCE and calls[-1] == "core/view/alerts"
    assert set(calls) <= zap_ops.ALLOWED_ENDPOINTS
    # The cookie *value* is never stored (ZAP quotes only the name; values that a rule
    # might quote are redacted by the adapter).
    assert "abc123SECRET" not in json.dumps(r.raw)
    assert [p for _, _, p in web.requests] == ["/"]  # one request, no spider


def test_zap_hardened_application_has_no_relevant_alerts() -> None:
    hardened = {
        "Content-Type": "text/plain; charset=utf-8",
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cache-Control": "no-store",
    }
    r, web = _scan({"/": lambda h: (200, hardened)})
    assert r.outcome == "success", r.raw
    relevant = [a for a in r.raw["alerts"] if a["risk"] in ("Medium", "High")]
    assert relevant == [], relevant
    names = _names(r)
    for absent in ("Content Security Policy", "X-Content-Type-Options", "Strict-Transport"):
        assert not any(absent in n and "Not Set" in n for n in names), names
    assert [p for _, _, p in web.requests] == ["/"]


def test_target_outside_the_authorised_networks_never_reaches_zap(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from cyberaudit_agent.netguard import Guard, NetworkPolicy

    calls: list[str] = []
    real_call = zap_ops.ZapClient.call
    monkeypatch.setattr(
        zap_ops.ZapClient,
        "call",
        lambda self, endpoint, **kw: calls.append(endpoint) or real_call(self, endpoint, **kw),
    )
    web = WebTarget(https_routes={"/": lambda h: (200, {})}, cert=self_signed([HOST])).start()
    dns = LocalDns({HOST: {"A": ["10.99.0.10"]}}).start()
    try:
        ctx = _zap_ctx(web, dns)
        # Cloud guard without the test allowance: 10.99.0.10 is not public.
        ctx.guard = Guard(NetworkPolicy.build("cloud"), ctx.resolver)
        with pytest.raises(GuardError, match="address_not_public"):
            zap_ops.passive_scan(ctx, HOST)
        # A name resolving to cloud metadata is refused the same way.
        dns.records["meta.acme.example"] = {"A": ["169.254.169.254"]}
        with pytest.raises(GuardError, match="address_forbidden"):
            zap_ops.passive_scan(_zap_ctx(web, dns), "meta.acme.example")
    finally:
        web.stop()
        dns.stop()
    assert calls == [] and web.requests == []


def test_expired_or_stopped_task_never_reaches_zap(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Expired envelope: refused by the executor. Stop before start: never executed."""
    import time as _time

    from cyberaudit_agent import runner as runner_mod
    from tests.test_cancellation import Platform, _runner
    from tests.test_envelope import payload, sign

    calls: list[str] = []
    monkeypatch.setattr(zap_ops.ZapClient, "call", lambda self, e, **kw: calls.append(e) or {})
    now = int(_time.time())
    expired = sign(payload(issued_at=now - 900, not_after=now - 60))
    from cyberaudit_agent.config import RuntimeOptions

    options = RuntimeOptions(zap_url=ZAP_URL)
    assert _runner(tmp_path, Platform(expired), options).run_once().startswith("rejected:")
    platform = Platform(sign(payload()), go=False)  # revoked / stopped after the claim
    (tmp_path / "b").mkdir()
    assert _runner(tmp_path / "b", platform, options).run_once() == "not_started"
    assert calls == []
    assert runner_mod.REGISTRY["web.passive"] is zap_ops.passive_scan


def test_stop_while_zap_fetches_the_target(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """ZAP is waiting on a target that never answers; the stop aborts our call to ZAP
    within the watchdog period. ZAP's own request to the target is not ours to abort:
    it ends with ZAP's timeout (documented residual)."""
    import threading
    import time as _time

    from cyberaudit_agent.operations.base import Watchdog
    from tests.test_cancellation import Tarpit

    pit = Tarpit("silent")
    dns = LocalDns({HOST: {"A": ["10.99.0.10"]}}).start()
    try:
        web = dataclasses.make_dataclass("W", ["http_port", "https_port"])(pit.port, pit.port)
        ctx = _zap_ctx(web, dns, per_check_timeout_seconds=60)  # type: ignore[arg-type]
        ctx.begin_operation("web.passive")
        threading.Timer(1.5, ctx.cancel.set).start()
        start = _time.monotonic()
        with Watchdog(ctx):
            try:
                out: object = zap_ops.passive_scan(ctx, HOST)
            except Exception as exc:
                out = exc
        elapsed = _time.monotonic() - start
        assert elapsed < 1.5 + 1.5, elapsed
        # Either the aborted ZAP call surfaces as "unavailable" (marked interrupted by
        # execute()) or the stop is seen at the next check: never a success.
        assert not (hasattr(out, "outcome") and out.outcome == "success"), out  # type: ignore[union-attr]
        assert "stopped" in ctx.scope.aborts or out.__class__.__name__ == "Cancelled"
    finally:
        pit.stop()
        dns.stop()


def test_secret_header_values_are_redacted_from_zap_evidence() -> None:
    assert (
        zap_ops.redact("Set-Cookie: sid=topsecret; Path=/") == "Set-Cookie: sid=<redacted>; Path=/"
    )
    assert zap_ops.redact("cookie: a=1") == "cookie: a=<redacted>"
    assert zap_ops.redact("Authorization: Bearer abc.def") == "Authorization: Bearer <redacted>"
    assert zap_ops.redact("Server: nginx") == "Server: nginx"
