"""DKIM signing of outgoing mail (RFC 6376, rsa-sha256, relaxed/relaxed).

The private key comes from the secret manager (``CA_SMTP_DKIM_KEY``); the public key
is published by the domain owner as ``<selector>._domainkey.<domain>`` TXT. Only the
headers below are signed; each is signed once (the message carries one of each).
"""

from __future__ import annotations

import base64
import hashlib
import re
import time
from email.message import EmailMessage

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

SIGNED_HEADERS = ("from", "to", "subject", "date", "message-id", "mime-version", "content-type")
_WSP = re.compile(r"[ \t]+")


def _relaxed_header(name: str, value: str) -> str:
    value = re.sub(r"\r?\n", "", value)  # unfold
    value = _WSP.sub(" ", value).strip()
    return f"{name.lower().strip()}:{value}"


def _relaxed_body(body: bytes) -> bytes:
    lines = body.replace(b"\r\n", b"\n").split(b"\n")
    out = [re.sub(rb"[ \t]+", b" ", line).rstrip(b" \t") for line in lines]
    while out and out[-1] == b"":
        out.pop()
    return b"".join(line + b"\r\n" for line in out)


def _raw_header_values(raw: bytes) -> dict[str, str]:
    head = raw.replace(b"\r\n", b"\n").split(b"\n\n", 1)[0].decode("ascii", "replace")
    values: dict[str, str] = {}
    current: str | None = None
    for line in head.split("\n"):
        if line[:1] in (" ", "\t") and current is not None:
            values[current] += "\r\n" + line
            continue
        name, _, value = line.partition(":")
        current = name.strip().lower()
        values.setdefault(current, value)
    return values


def sign_message(
    msg: EmailMessage, *, selector: str, domain: str, private_key_pem: bytes, now: int | None = None
) -> bytes:
    """Returns the message as wire bytes (CRLF) with a DKIM-Signature header first.

    The signature is computed over these exact bytes; the header is prepended as raw
    text (never re-encoded or re-folded by the email package), so the caller must send
    the returned bytes unchanged.
    """
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise ValueError("DKIM key must be RSA, at least 2048 bits")
    raw = msg.as_bytes(policy=msg.policy.clone(linesep="\r\n"))
    body = raw.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw else b""
    # RFC 6376/8301: rsa-sha256 is the algorithm receivers verify; no stronger option
    # is interoperable today.
    body_hash = base64.b64encode(hashlib.sha256(_relaxed_body(body)).digest()).decode()
    headers = _raw_header_values(raw)
    signed = [h for h in SIGNED_HEADERS if h in headers]
    tags = (
        f"v=1; a=rsa-sha256; c=relaxed/relaxed; d={domain}; s={selector}; "
        f"t={now or int(time.time())}; h={':'.join(signed)}; bh={body_hash}; b="
    )
    data = "".join(_relaxed_header(h, headers[h]) + "\r\n" for h in signed)
    data += _relaxed_header("dkim-signature", tags)
    signature = base64.b64encode(
        key.sign(data.encode(), padding.PKCS1v15(), hashes.SHA256())
    ).decode()
    # Fold the long b= value (whitespace inside tag values is ignored by verifiers).
    folded = "\r\n\t".join(signature[i : i + 72] for i in range(0, len(signature), 72))
    return b"DKIM-Signature: " + (tags + folded).encode() + b"\r\n" + raw
