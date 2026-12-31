"""Passkeys and security keys (Sprint 22, R34).

A key signs a challenge together with the address of the page that asked, so an answer
obtained by a false page is of no use here: that is the difference from a code. What is
checked: the challenge is ours, was made for this purpose and session, is a few minutes old
at most and is used once; the page's address; the signature; and the counter of the keys
that have one.

Who counts keys or changes them holds the person's row (``lock_user``).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import secrets
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

import webauthn
from fastapi import status
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from webauthn.helpers import options_to_json_dict
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    CredentialDeviceType,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.core.accounts import (
    KEY_CHALLENGE_MINUTES,
    KEYS_MAX,
    KEYS_WITHOUT_CODES,
    KeyPurpose,
)
from app.core.config import get_settings
from app.core.errors import AppError, not_found
from app.db.base import utcnow
from app.models import User, UserKey, UserKeyChallenge, UserSession
from app.schemas.user_keys import KeyAnswerIn, NewKeyIn

_MINUTES = timedelta(minutes=KEY_CHALLENGE_MINUTES)
# What reading an answer made up by somebody may raise, besides the library's own.
_MALFORMED = (WebAuthnException, ValueError, TypeError, KeyError, AttributeError, IndexError)


class KeyRefusedError(Exception):
    """``reason``: for the log, never for the answer. ``user_id``: whose key it was."""

    def __init__(self, reason: str, user_id: uuid.UUID | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.user_id = user_id


@dataclass(frozen=True)
class Answered:
    key: UserKey
    # The key checked the person (PIN, finger, face), not only that somebody touched it.
    verified: bool


def _place() -> tuple[str, str]:
    """The address keys belong to, and the only page that may ask for them."""
    url = urlsplit(get_settings().app_base_url)
    port = f":{url.port}" if url.port else ""
    return url.hostname or "", f"{url.scheme}://{url.hostname}{port}"


def _bytes(value: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError):
        raise KeyRefusedError("malformed") from None


def _sum(challenge: bytes) -> str:
    return hashlib.sha256(challenge).hexdigest()


# --- reading -------------------------------------------------------------------------------


def of(db: Session, user_id: uuid.UUID) -> list[UserKey]:
    return list(
        db.scalars(
            select(UserKey)
            .where(UserKey.user_id == user_id)
            .order_by(UserKey.created_at, UserKey.id)
        )
    )


def count(db: Session, user_id: uuid.UUID) -> int:
    return db.scalar(select(func.count()).where(UserKey.user_id == user_id)) or 0


def _described(keys: list[UserKey]) -> list[PublicKeyCredentialDescriptor]:
    known = {t.value for t in AuthenticatorTransport}
    return [
        PublicKeyCredentialDescriptor(
            id=k.credential_id,
            transports=[
                AuthenticatorTransport(t) for t in (k.transports or "").split() if t in known
            ]
            or None,
        )
        for k in keys
    ]


# --- asking --------------------------------------------------------------------------------


def _challenge(db: Session, purpose: KeyPurpose, session: UserSession | None) -> bytes:
    challenge = secrets.token_bytes(32)
    db.add(
        UserKeyChallenge(
            challenge_hash=_sum(challenge),
            purpose=purpose.value,
            user_id=session.user_id if session else None,
            session_id=session.id if session else None,
            expires_at=utcnow() + _MINUTES,
        )
    )
    db.flush()
    return challenge


def ask_new(db: Session, user: User, session: UserSession) -> dict[str, Any]:
    """The options for ``navigator.credentials.create``. The caller confirmed the identity."""
    keys = of(db, user.id)
    if len(keys) >= KEYS_MAX:
        raise AppError("keys.limit", status.HTTP_409_CONFLICT)
    options = webauthn.generate_registration_options(
        rp_id=_place()[0],
        rp_name=get_settings().app_name,
        # Random as it is; says nothing about the person to whoever finds the key.
        user_id=user.id.bytes,
        user_name=user.email,
        user_display_name=user.full_name,
        challenge=_challenge(db, KeyPurpose.ADD, session),
        timeout=int(_MINUTES.total_seconds() * 1000),
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
        exclude_credentials=_described(keys),
    )
    out = options_to_json_dict(options)
    out["extensions"] = {"credProps": True}
    return out


def ask(db: Session, purpose: KeyPurpose, session: UserSession | None = None) -> dict[str, Any]:
    """The options for ``navigator.credentials.get``. Without a session no key is named: the
    answer is the same whether or not anybody has one."""
    keys = of(db, session.user_id) if session else []
    if session and not keys:
        raise AppError("keys.none", status.HTTP_409_CONFLICT)
    options = webauthn.generate_authentication_options(
        rp_id=_place()[0],
        challenge=_challenge(db, purpose, session),
        timeout=int(_MINUTES.total_seconds() * 1000),
        allow_credentials=_described(keys),
        user_verification=UserVerificationRequirement.REQUIRED
        if purpose == KeyPurpose.ALONE
        else UserVerificationRequirement.PREFERRED,
    )
    return options_to_json_dict(options)


# --- the answer ----------------------------------------------------------------------------


def _take(
    db: Session, client_data: bytes, purpose: KeyPurpose, session: UserSession | None
) -> bytes:
    """The challenge that was answered; from now on it answers nothing."""
    try:
        said = json.loads(client_data)
        challenge = _bytes(said["challenge"])
        framed = said.get("crossOrigin", False)
    except _MALFORMED:
        raise KeyRefusedError("malformed") from None
    if framed:
        raise KeyRefusedError("other_page")
    row = db.execute(
        delete(UserKeyChallenge)
        .where(UserKeyChallenge.challenge_hash == _sum(challenge))
        .returning(
            UserKeyChallenge.purpose, UserKeyChallenge.session_id, UserKeyChallenge.expires_at
        )
        .execution_options(synchronize_session=False)
    ).one_or_none()
    if row is None:
        raise KeyRefusedError("unknown_challenge")
    if row.purpose != purpose or row.session_id != (session.id if session else None):
        raise KeyRefusedError("other_purpose")
    if row.expires_at <= utcnow():
        raise KeyRefusedError("too_late")
    return challenge


def add(db: Session, user: User, session: UserSession, body: NewKeyIn) -> UserKey:
    """With the person's row locked. Raises ``KeyRefusedError``; the challenge is spent."""
    client_data = _bytes(body.client_data)
    challenge = _take(db, client_data, KeyPurpose.ADD, session)
    if count(db, user.id) >= KEYS_MAX:
        raise AppError("keys.limit", status.HTTP_409_CONFLICT)
    rp_id, origin = _place()
    try:
        made = webauthn.verify_registration_response(
            credential={
                "id": body.id,
                "rawId": body.id,
                "type": "public-key",
                "response": {
                    "clientDataJSON": body.client_data,
                    "attestationObject": body.attestation,
                },
            },
            expected_challenge=challenge,
            expected_rp_id=rp_id,
            expected_origin=origin,
        )
    except _MALFORMED as exc:
        raise KeyRefusedError(_reason(client_data, origin)) from exc
    if made.credential_id != _bytes(body.id):
        raise KeyRefusedError("invalid")
    key = UserKey(
        user_id=user.id,
        credential_id=made.credential_id,
        public_key=made.credential_public_key,
        sign_count=made.sign_count,
        name=body.name,
        alone=body.discoverable and made.user_verified,
        synced=made.credential_device_type == CredentialDeviceType.MULTI_DEVICE,
        transports=" ".join(body.transports) or None,
    )
    try:
        with db.begin_nested():
            db.add(key)
    except IntegrityError:
        raise AppError("keys.already", status.HTTP_409_CONFLICT) from None
    return key


def _reason(client_data: bytes, origin: str) -> str:
    try:
        return "invalid" if json.loads(client_data)["origin"] == origin else "other_page"
    except _MALFORMED:
        return "malformed"


def owner(db: Session, body: KeyAnswerIn) -> uuid.UUID:
    """Whose key it says it is, before anything is proven: to lock the person's row first."""
    found = db.scalar(select(UserKey.user_id).where(UserKey.credential_id == _bytes(body.id)))
    if found is None:
        raise KeyRefusedError("unknown_key")
    if body.user_handle is not None and _bytes(body.user_handle) != found.bytes:
        raise KeyRefusedError("other_account", found)
    return found


def answered(
    db: Session,
    user_id: uuid.UUID,
    body: KeyAnswerIn,
    purpose: KeyPurpose,
    session: UserSession | None = None,
) -> Answered:
    """With the person's row locked. Raises ``KeyRefusedError``. The challenge is spent in
    both cases; the caller commits."""
    client_data = _bytes(body.client_data)
    challenge = _take(db, client_data, purpose, session)
    key = db.scalar(
        select(UserKey)
        .where(UserKey.credential_id == _bytes(body.id), UserKey.user_id == user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if key is None:
        raise KeyRefusedError("unknown_key", user_id)
    rp_id, origin = _place()
    try:
        said = webauthn.verify_authentication_response(
            credential={
                "id": body.id,
                "rawId": body.id,
                "type": "public-key",
                "response": {
                    "clientDataJSON": body.client_data,
                    "authenticatorData": body.authenticator_data,
                    "signature": body.signature,
                },
            },
            expected_challenge=challenge,
            expected_rp_id=rp_id,
            expected_origin=origin,
            credential_public_key=key.public_key,
            credential_current_sign_count=0,  # compared below, to know this from the rest
            require_user_verification=purpose == KeyPurpose.ALONE,
        )
    except _MALFORMED as exc:
        raise KeyRefusedError(_reason(client_data, origin), user_id) from exc
    if (said.new_sign_count or key.sign_count) and said.new_sign_count <= key.sign_count:
        # Properly signed, and yet it counts less than before: there are two of it.
        raise KeyRefusedError("counter", user_id)
    key.sign_count = said.new_sign_count
    key.last_used_at = utcnow()
    db.flush()
    return Answered(key, said.user_verified)


# --- changing ------------------------------------------------------------------------------


def one(db: Session, user_id: uuid.UUID, key_id: uuid.UUID) -> UserKey:
    key = db.scalar(select(UserKey).where(UserKey.id == key_id, UserKey.user_id == user_id))
    if key is None:
        raise not_found()
    return key


def may_remove(user: User, keys: int) -> bool:
    return user.codes_off_at is None or keys > KEYS_WITHOUT_CODES


def remove(db: Session, user: User, key_id: uuid.UUID) -> None:
    """With the person's row locked."""
    key = one(db, user.id, key_id)
    if not may_remove(user, count(db, user.id)):
        raise AppError("keys.two_stay", status.HTTP_409_CONFLICT)
    db.delete(key)
    db.flush()


def forget(db: Session, user: User) -> int:
    """All of them, and codes work again: an administrator's reset."""
    user.codes_off_at = None
    gone = db.execute(delete(UserKey).where(UserKey.user_id == user.id))
    return int(getattr(gone, "rowcount", 0) or 0)


def turn_codes_off(db: Session, user: User) -> None:
    """With the person's row locked."""
    if user.codes_off_at is not None:
        raise AppError("keys.codes_already_off", status.HTTP_409_CONFLICT)
    if count(db, user.id) < KEYS_WITHOUT_CODES:
        raise AppError("keys.two_needed", status.HTTP_409_CONFLICT)
    user.codes_off_at = utcnow()


def purge(db: Session) -> int:
    gone = db.execute(delete(UserKeyChallenge).where(UserKeyChallenge.expires_at < utcnow()))
    return int(getattr(gone, "rowcount", 0) or 0)


# --- platform administrators ---------------------------------------------------------------


def administrators_with_two(db: Session) -> int:
    two = (
        select(UserKey.user_id).group_by(UserKey.user_id).having(func.count() >= KEYS_WITHOUT_CODES)
    )
    return (
        db.scalar(
            select(func.count())
            .select_from(User)
            .where(User.is_platform_admin.is_(True), User.is_active.is_(True), User.id.in_(two))
        )
        or 0
    )


def assert_administrators_can_enter(db: Session) -> None:
    """At the start of the API, when administrators need a key."""
    if get_settings().platform_admin_key_required and not administrators_with_two(db):
        raise RuntimeError(
            "CA_PLATFORM_ADMIN_KEY_REQUIRED is on, but no active platform administrator has "
            "two keys. Turn it off, let at least one add two keys in Settings, then turn it on."
        )
