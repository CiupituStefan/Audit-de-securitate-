"""R10: structured logs for central collection.

* One JSON object per line on stdout (``CA_LOG_FORMAT=json``, the default outside
  development): UTC timestamp with milliseconds, level, logger, message, service,
  environment, ``correlation_id`` and ``stream``.
* ``stream`` separates the audit trail (``cyberaudit.audit`` logger: one line per
  audit event, mirroring the append-only ``audit_events`` table) from technical logs,
  so the collector routes them to different indexes with different retention and
  access (docs/OPERATIONS.md).
* The correlation id is the HTTP ``X-Request-ID`` (validated, or generated), carried
  into Celery tasks in the message headers, so one user action can be followed from
  the API through the worker, the renderer and the signature provider.
* Every record passes a redaction filter: bearer tokens, JWTs, cookies, passwords,
  API keys, private-key PEM blocks and ``key=value`` secrets are masked in the
  message, the arguments, the exception text and any extra field whose name says it is
  secret. Documents and keys are never passed to a logger; the filter is the second
  line of defence, not the first.
"""

from __future__ import annotations

import contextvars
import json
import logging
import re
import sys
import time
import traceback
from datetime import UTC, datetime
from typing import Any

correlation_id: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "correlation_id", default=None
)

MASK = "[REDACTED]"

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)", re.S
        ),
        "-----BEGIN PRIVATE KEY-----" + MASK,
    ),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 " + MASK),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), MASK),
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
            r"client[_-]?secret|authorization|cookie|session|csrf[_-]?token|mfa[_-]?code|totp)"
            r"(\"?\s*[:=]\s*\"?)([^\s\"',;&]+)"
        ),
        r"\1\2" + MASK,
    ),
    # Credentials in URLs: scheme://user:password@host
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^@\s/]+@"), r"\1" + MASK + "@"),
]

_SECRET_FIELD = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|authorization|cookie|private[_-]?key|"
    r"credential|signature_value|document_bytes|content)"
)

# Attributes of every LogRecord; anything else was passed with ``extra=``.
_STANDARD = set(vars(logging.makeLogRecord({}))) | {"message", "asctime", "taskName"}


def redact(text: str) -> str:
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


def _redact_value(key: str, value: Any) -> Any:
    if _SECRET_FIELD.search(key):
        return MASK
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {k: _redact_value(str(k), v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_value(key, v) for v in value]
    return value


class RedactingFilter(logging.Filter):
    """Masks secrets in the rendered message and in extra fields; adds the correlation
    id. Installed on the handlers, so it sees every record."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            message = str(record.msg)
        record.msg = redact(message)
        record.args = None
        if record.exc_info and record.exc_info[0] is not None:
            record.exc_text = redact("".join(traceback.format_exception(*record.exc_info)))
            record.exc_info = None
        for key in list(vars(record)):
            if key not in _STANDARD:
                setattr(record, key, _redact_value(key, getattr(record, key)))
        if getattr(record, "correlation_id", None) is None:
            record.correlation_id = correlation_id.get()
        return True


class JsonFormatter(logging.Formatter):
    def __init__(self, service: str, environment: str) -> None:
        super().__init__()
        self.service = service
        self.environment = environment

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, UTC)
        out: dict[str, Any] = {
            "ts": ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z",
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "service": self.service,
            "environment": self.environment,
            "stream": "audit" if record.name == "cyberaudit.audit" else "app",
            "correlation_id": getattr(record, "correlation_id", None),
        }
        for key, value in vars(record).items():
            if key not in _STANDARD and key not in out:
                out[key] = value
        if record.exc_text:
            out["exception"] = record.exc_text
        return json.dumps(out, default=str, ensure_ascii=False)


class TextFormatter(logging.Formatter):
    def __init__(self) -> None:
        super().__init__("%(asctime)sZ %(levelname)s %(name)s [%(correlation_id)s] %(message)s")
        self.converter = time.gmtime


def configure_logging(service: str, *, fmt: str | None = None, level: str | None = None) -> None:
    """Replace the root handlers with one stdout handler (JSON or text) behind the
    redaction filter. Idempotent."""
    from app.core.config import get_settings

    settings = get_settings()
    fmt = fmt or settings.log_format or ("text" if settings.is_dev_like else "json")
    handler = logging.StreamHandler(sys.stdout)
    handler.addFilter(RedactingFilter())
    handler.setFormatter(
        JsonFormatter(service, settings.environment) if fmt == "json" else TextFormatter()
    )
    handler.set_name("cyberaudit")
    root = logging.getLogger()
    for h in list(root.handlers):
        if h.get_name() == "cyberaudit" or isinstance(h, logging.StreamHandler):
            root.removeHandler(h)
    root.addHandler(handler)
    root.setLevel(level or settings.log_level)
    # Server and library loggers go through the same handler (no duplicates).
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access", "celery", "httpx"):
        lg = logging.getLogger(name)
        lg.handlers.clear()
        lg.propagate = True
    # httpx logs full URLs at INFO (query strings may carry keys): warnings only.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
