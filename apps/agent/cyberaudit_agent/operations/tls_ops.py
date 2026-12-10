"""tls.certificate and tls.protocols: ordinary TLS handshakes to the validated address."""

from __future__ import annotations

import socket
import ssl
import warnings
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from cyberaudit_agent.netguard import GuardError
from cyberaudit_agent.operations.base import (
    INCOMPLETE,
    SUCCESS,
    UNAVAILABLE,
    OpContext,
    OpResult,
)

PORT = 443


def hostname_matches(host: str, names: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for name in names:
        n = name.lower().rstrip(".")
        if n == host:
            return True
        if n.startswith("*.") and host.count(".") == n.count(".") and host.endswith(n[1:]):
            return True
    return False


def _handshake(ctx: OpContext, host: str, context: ssl.SSLContext) -> tuple[ssl.SSLSocket, str]:
    sock, addr = ctx.connect(host, ctx.port(PORT))  # registered: aborted on stop/timeout
    server_name = host if not _is_ip(host) else None
    try:
        # wrap_socket() takes over the descriptor immediately: register the TLS socket
        # *before* the handshake so a stop can abort a stalled handshake.
        tls = context.wrap_socket(sock, server_hostname=server_name, do_handshake_on_connect=False)
    except Exception:
        ctx.release(sock)
        raise
    ctx.scope.discard_socket(sock)
    ctx.scope.add_socket(tls)
    try:
        tls.do_handshake()
    except Exception:
        ctx.release(tls)
        raise
    return tls, str(addr)


def _close(ctx: OpContext, tls: ssl.SSLSocket) -> None:
    ctx.release(tls)


def _is_ip(host: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        return True
    except OSError:
        return False


def _describe(cert: x509.Certificate, host: str) -> dict[str, Any]:
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        dns_names = san.get_values_for_type(x509.DNSName)  # type: ignore[attr-defined]
        ip_names = [str(i) for i in san.get_values_for_type(x509.IPAddress)]  # type: ignore[attr-defined]
    except x509.ExtensionNotFound:
        dns_names, ip_names = [], []
    cn = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    public = cert.public_key()
    if isinstance(public, rsa.RSAPublicKey):
        key_type, bits = "RSA", public.key_size
    elif isinstance(public, ec.EllipticCurvePublicKey):
        key_type, bits = "EC", public.curve.key_size
    else:
        key_type, bits = type(public).__name__, None
    not_after = cert.not_valid_after_utc
    sig = cert.signature_hash_algorithm
    match = (host in ip_names) if _is_ip(host) else hostname_matches(host, list(dns_names))
    return {
        "subject_cn": str(cn[0]) if cn else None,
        "san": list(dns_names)[:50] + ip_names[:10],
        "issuer": cert.issuer.rfc4514_string()[:300],
        "self_signed": cert.issuer == cert.subject,
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": (not_after - datetime.now(UTC)).days,
        "hostname_match": match,
        "key_type": key_type,
        "key_bits": bits,
        "signature_algorithm": (
            f"{sig.name}With{key_type}"
            if sig is not None
            else cert.signature_algorithm_oid.dotted_string
        ),
        "serial": format(cert.serial_number, "x"),
    }


def certificate(ctx: OpContext, host: str) -> OpResult:
    ctx.check()
    raw: dict[str, Any] = {"host": host, "port": PORT}
    insecure = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    insecure.check_hostname = False
    insecure.verify_mode = ssl.CERT_NONE  # we only read the certificate here
    try:
        tls, ip = _handshake(ctx, host, insecure)
    except GuardError:
        raise
    except (OSError, ssl.SSLError) as exc:
        raw["error"] = type(exc).__name__
        return OpResult("tls.certificate", host, UNAVAILABLE, raw, error_code="tls_unreachable")
    try:
        der = tls.getpeercert(binary_form=True)
        raw.update({"ip": ip, "negotiated_protocol": tls.version()})
    finally:
        _close(ctx, tls)
    if not der:
        return OpResult("tls.certificate", host, INCOMPLETE, raw, error_code="no_certificate")
    raw.update(_describe(x509.load_der_x509_certificate(der), host))
    # Trust evaluation with the system store, on a new connection to the same address.
    ctx.check()
    trusted_ctx = ssl.create_default_context()
    trusted_ctx.check_hostname = False
    try:
        tls2, _ = _handshake(ctx, host, trusted_ctx)
        _close(ctx, tls2)
        raw["chain_trusted"], raw["verify_error"] = True, None
    except ssl.SSLCertVerificationError as exc:
        raw["chain_trusted"], raw["verify_error"] = False, (exc.verify_message or "")[:200]
    except (OSError, ssl.SSLError):
        raw["chain_trusted"], raw["verify_error"] = None, "trust_check_failed"
        return OpResult("tls.certificate", host, INCOMPLETE, raw, error_code="trust_check_failed")
    return OpResult("tls.certificate", host, SUCCESS, raw)


_VERSIONS = {
    "TLSv1": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}


def protocols(ctx: OpContext, host: str) -> OpResult:
    """One handshake per protocol version. ``None`` = the local TLS library cannot offer
    that version, so it could not be tested (reported honestly, never as 'disabled')."""
    result: dict[str, bool | None] = {}
    errors = 0
    for name, version in _VERSIONS.items():
        ctx.check()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with warnings.catch_warnings():
                # Probing deprecated versions is the purpose of this check.
                warnings.simplefilter("ignore", DeprecationWarning)
                context.minimum_version = version
                context.maximum_version = version
            if version < ssl.TLSVersion.TLSv1_2:
                context.set_ciphers("DEFAULT:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            result[name] = None
            continue
        try:
            tls, _ = _handshake(ctx, host, context)
            _close(ctx, tls)
            result[name] = True
        except GuardError:
            raise
        except ssl.SSLError as exc:
            # The client could not even offer it (library build) vs. server refusal.
            reason = (exc.reason or "").upper()
            result[name] = (
                None if "NO_PROTOCOLS_AVAILABLE" in reason or "NO_CIPHERS" in reason else False
            )
        except OSError:
            errors += 1
            result[name] = None
    raw = {"host": host, "port": PORT, "protocols": result}
    if errors == len(_VERSIONS):
        return OpResult("tls.protocols", host, UNAVAILABLE, raw, error_code="tls_unreachable")
    if errors:
        return OpResult("tls.protocols", host, INCOMPLETE, raw, error_code="partial")
    return OpResult("tls.protocols", host, SUCCESS, raw)
