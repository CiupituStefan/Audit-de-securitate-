"""Sprint 22: passkeys and security keys. The bytes travel as base64url, as in WebAuthn."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from pydantic import Field, StringConstraints

from app.core.accounts import KEY_NAME_MAX
from app.schemas.common import ApiModel

_B64 = r"^[A-Za-z0-9_-]+$"
CredentialId = Annotated[str, StringConstraints(max_length=1400, pattern=_B64)]
Bytes = Annotated[str, StringConstraints(max_length=8192, pattern=_B64)]
KeyName = Annotated[
    str,
    # One line: it is written in the e-mail about the key.
    StringConstraints(
        strip_whitespace=True, min_length=1, max_length=KEY_NAME_MAX, pattern=r"^[^\x00-\x1f\x7f]+$"
    ),
]


class KeyAnswerIn(ApiModel):
    """What a key answered (``navigator.credentials.get``)."""

    id: CredentialId
    client_data: Bytes
    authenticator_data: Bytes
    signature: Bytes
    user_handle: Bytes | None = None


class NewKeyIn(ApiModel):
    """A key that was just made (``navigator.credentials.create``)."""

    name: KeyName
    id: CredentialId
    client_data: Bytes
    attestation: Annotated[str, StringConstraints(max_length=32768, pattern=_B64)]
    transports: list[Annotated[str, StringConstraints(max_length=20, pattern=r"^[a-z-]+$")]] = (
        Field(default=[], max_length=6)
    )
    # What the browser says: the key remembers the account by itself.
    discoverable: bool = False


class KeyNameIn(ApiModel):
    name: KeyName


class KeyOut(ApiModel):
    id: uuid.UUID
    name: str
    alone: bool
    synced: bool
    created_at: datetime
    last_used_at: datetime | None


class KeysOut(ApiModel):
    keys: list[KeyOut]
    codes_off: bool
    can_add: bool
    # Enough keys to turn codes off, and none too many to remove one while they are off.
    can_turn_codes_off: bool
    can_remove: bool


class KeyOptionsOut(ApiModel):
    """Given as it is to the browser."""

    options: dict[str, Any]
