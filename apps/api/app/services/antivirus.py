"""Antivirus scanning through ClamAV's clamd daemon (TCP, INSTREAM protocol).

A file is considered safe **only** when clamd answered ``OK`` for it. Any other
outcome — connection refused, timeout, size limit exceeded, malformed reply, scanning
disabled — is reported as ``error`` and the document stays in quarantine.
"""

from __future__ import annotations

import logging
import socket
import struct
from dataclasses import dataclass
from enum import StrEnum

from app.core.config import get_settings

logger = logging.getLogger("cyberaudit.antivirus")

CHUNK = 64 * 1024


class ScanStatus(StrEnum):
    PENDING = "pending"  # stored in quarantine, not scanned yet
    CLEAN = "clean"
    INFECTED = "infected"
    ERROR = "error"  # scan could not be completed; still quarantined


@dataclass(frozen=True)
class ScanResult:
    status: ScanStatus
    engine: str | None = None  # e.g. "ClamAV 1.4.3/27482/Tue Dec  8 09:25:02 2026"
    signature: str | None = None  # virus name when infected
    error: str | None = None  # short, non-sensitive reason when status=error


class ClamdScanner:
    def __init__(self, host: str, port: int, timeout: float) -> None:
        self.host, self.port, self.timeout = host, port, timeout

    def _command(self, payload: bytes, stream: bytes | None = None) -> str:
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
            sock.sendall(payload)
            if stream is not None:
                for i in range(0, len(stream), CHUNK):
                    chunk = stream[i : i + CHUNK]
                    sock.sendall(struct.pack("!L", len(chunk)) + chunk)
                sock.sendall(struct.pack("!L", 0))
            reply = b""
            while not reply.endswith(b"\0"):
                part = sock.recv(4096)
                if not part:
                    break
                reply += part
        return reply.rstrip(b"\0").decode("utf-8", "replace").strip()

    def version(self) -> str:
        return self._command(b"zVERSION\0")

    def scan(self, data: bytes) -> ScanResult:
        try:
            engine = self.version()
            reply = self._command(b"zINSTREAM\0", data)
        except (OSError, TimeoutError) as exc:
            logger.warning("Antivirus unavailable: %s", type(exc).__name__)
            return ScanResult(ScanStatus.ERROR, error="unavailable")
        # Replies: "stream: OK", "stream: <Signature> FOUND", "INSTREAM size limit exceeded. ERROR"
        if reply == "stream: OK":
            return ScanResult(ScanStatus.CLEAN, engine=engine)
        if reply.startswith("stream: ") and reply.endswith(" FOUND"):
            signature = reply[len("stream: ") : -len(" FOUND")].strip()[:200]
            return ScanResult(ScanStatus.INFECTED, engine=engine, signature=signature)
        logger.warning("Antivirus returned an unexpected reply (%d chars)", len(reply))
        error = "size_limit" if "size limit" in reply.lower() else "unexpected_reply"
        return ScanResult(ScanStatus.ERROR, engine=engine, error=error)


class DisabledScanner:
    """Development option only (refused in staging/production). Never reports clean."""

    def scan(self, data: bytes) -> ScanResult:
        return ScanResult(ScanStatus.ERROR, error="not_configured")


def get_scanner() -> ClamdScanner | DisabledScanner:
    settings = get_settings()
    if settings.av_backend == "disabled":
        return DisabledScanner()
    return ClamdScanner(settings.av_clamd_host, settings.av_clamd_port, settings.av_timeout_seconds)
