"""A passkey made of software, for the tests (Sprint 22): it answers as a real one does, and
wrongly in the ways an attacker would."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct
from typing import Any

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

ORIGIN = "http://localhost:3000"  # CA_APP_BASE_URL of the tests
RP_ID = "localhost"

UP, UV, BE, BS, AT = 0x01, 0x04, 0x08, 0x10, 0x40


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class SoftKey:
    def __init__(
        self,
        *,
        verifies: bool = True,
        synced: bool = False,
        counts: bool = True,
        origin: str = ORIGIN,
        rp_id: str = RP_ID,
    ) -> None:
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.id = secrets.token_bytes(32)
        self.count = 0
        self.verifies, self.synced, self.counts = verifies, synced, counts
        self.origin, self.rp_id = origin, rp_id
        self.user_handle: str | None = None

    def _flags(self) -> int:
        return UP | (UV if self.verifies else 0) | (BE | BS if self.synced else 0)

    def _data(self, extra: bytes = b"", flags: int = 0) -> bytes:
        self.count += 1 if self.counts else 0
        return (
            hashlib.sha256(self.rp_id.encode()).digest()
            + bytes([self._flags() | flags])
            + struct.pack(">I", self.count)
            + extra
        )

    def _client(self, kind: str, challenge: str, **more: Any) -> bytes:
        said = {"type": kind, "challenge": challenge, "origin": self.origin, "crossOrigin": False}
        return json.dumps(said | more).encode()

    def create(
        self, options: dict[str, Any], name: str = "Test key", **said: Any
    ) -> dict[str, Any]:
        self.user_handle = options["user"]["id"]
        numbers = self.private.public_key().public_numbers()
        cose = {
            1: 2,
            3: -7,
            -1: 1,
            -2: numbers.x.to_bytes(32, "big"),
            -3: numbers.y.to_bytes(32, "big"),
        }
        attested = bytes(16) + struct.pack(">H", len(self.id)) + self.id + cbor2.dumps(cose)
        made = {"fmt": "none", "attStmt": {}, "authData": self._data(attested, AT)}
        return {
            "name": name,
            "id": b64(self.id),
            "client_data": b64(self._client("webauthn.create", options["challenge"], **said)),
            "attestation": b64(cbor2.dumps(made)),
            "transports": ["internal", "hybrid"],
            "discoverable": True,
        }

    def get(self, options: dict[str, Any], *, handle: bool = True, **said: Any) -> dict[str, Any]:
        client = self._client("webauthn.get", options["challenge"], **said)
        data = self._data()
        signed = self.private.sign(
            data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256())
        )
        return {
            "id": b64(self.id),
            "client_data": b64(client),
            "authenticator_data": b64(data),
            "signature": b64(signed),
            "user_handle": self.user_handle if handle else None,
        }
