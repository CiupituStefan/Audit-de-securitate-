"""Internal registry of allowed operations (the only things an executor can do)."""

from __future__ import annotations

from collections.abc import Callable

from cyberaudit_agent.operations import (
    discovery_ops,
    dns_ops,
    http_ops,
    tcp_ops,
    tls_ops,
    zap_ops,
)
from cyberaudit_agent.operations.base import OpContext, OpResult

Operation = Callable[[OpContext, str], OpResult]

# greenbone.scan is intentionally absent: the integration is INCOMPLETE and disabled.
REGISTRY: dict[str, Operation] = {
    "dns.records": dns_ops.records,
    "dns.security": dns_ops.security,
    "tls.certificate": tls_ops.certificate,
    "tls.protocols": tls_ops.protocols,
    "http.headers": http_ops.headers,
    "http.redirects": http_ops.redirects,
    "tcp.connect": tcp_ops.connect_scan,
    "web.passive": zap_ops.passive_scan,
    "discovery.sweep": discovery_ops.sweep,
}
