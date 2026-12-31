"""Sprint 15 — the encryption key is replaced while people sign in and enrol.

Committed data, one connection per thread (see tests/test_report_concurrency.py).

    CA_RUN_CONCURRENCY=1 pytest tests/test_encryption_concurrency.py
"""

from __future__ import annotations

import os
from typing import Any

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import crypto
from app.core.config import _DEV_PLACEHOLDER
from app.db.base import utcnow
from app.db.session import get_engine
from app.models import AuditEvent
from app.services import encryption
from tests.conftest import API, PASSWORD, TEST_MFA_SECRETS, LoggedIn, totp_now
from tests.test_encryption_rotation import Keys, keys  # noqa: F401
from tests.test_report_concurrency import app, connection, db, deadlocks, race  # noqa: F401

pytestmark = pytest.mark.skipif(
    os.environ.get("CA_RUN_CONCURRENCY") != "1",
    reason="committed-data concurrency suite: run with CA_RUN_CONCURRENCY=1 on its own",
)

N = 6


def next_code(secret: str) -> str:
    totp = pyotp.TOTP(secret)
    return str(totp.generate_otp(totp.timecode(utcnow()) + 1))


def test_replacement_during_sign_in_and_enrolment(  # type: ignore[no-untyped-def]
    db: Session,  # noqa: F811
    keys: Keys,  # noqa: F811
    make_user,
    session_for,
) -> None:
    old, new = (Fernet.generate_key().decode() for _ in range(2))
    # The suites run before this one leave their accounts, under the key of the test run.
    keys(old, _DEV_PLACEHOLDER)
    encryption.status(get_engine())  # works on an ordinary connection pool
    present = [make_user() for _ in range(N)]
    changing = [make_user() for _ in range(N)]
    sessions = [session_for(u) for u in changing]
    present_app = sessions[0].client.app
    db.commit()
    before = deadlocks(db)
    keys(new, old, _DEV_PLACEHOLDER)

    def replace(s: LoggedIn) -> Any:
        r = s.client.post(
            f"{API}/auth/mfa/replace",
            # Sprint 22 (R132): and a code of the one in use, not the one just signed in with.
            json={"current_password": PASSWORD, "code": next_code(TEST_MFA_SECRETS[s.user.id])},
            headers=s.headers(),
        )
        assert r.status_code == 200, r.text
        secret = r.json()["secret"]
        r = s.client.post(
            f"{API}/auth/mfa/enroll/confirm", json={"code": totp_now(secret)}, headers=s.headers()
        )
        assert r.status_code == 200, r.text
        return secret

    def sign_in(email: str, secret: str) -> Any:
        own = TestClient(present_app, base_url="http://testserver")
        r = own.post(f"{API}/auth/login", json={"email": email, "password": PASSWORD})
        assert r.status_code == 200, r.text
        r = own.post(
            f"{API}/auth/mfa/verify",
            json={"code": totp_now(secret)},
            headers={"X-CSRF-Token": own.cookies.get("ca_csrf") or ""},
        )
        assert r.status_code == 200, r.text
        return secret

    accounts = [(u.email, TEST_MFA_SECRETS[u.id]) for u in present]
    calls: list[Any] = [lambda: encryption.reencrypt(get_engine(), batch=1) for _ in range(2)]
    calls += [lambda s=s: replace(s) for s in sessions]
    calls += [lambda a=a: sign_in(*a) for a in accounts]
    out = race(calls)
    for r in out:
        assert not isinstance(r, BaseException), repr(r)

    # Nothing that was enrolled meanwhile was overwritten by the older value.
    db.expire_all()
    for user, secret in zip(changing, out[2 : 2 + N], strict=True):
        db.refresh(user)
        assert crypto.decrypt(user.mfa_secret_encrypted) == secret
    for user in present:
        db.refresh(user)
        assert crypto.decrypt(user.mfa_secret_encrypted) == TEST_MFA_SECRETS[user.id]
    encryption.reencrypt(get_engine())
    assert encryption.finished(encryption.status(get_engine()))
    keys(new)
    for user in present:
        session_for(user)
    assert deadlocks(db) == before
    done = select(func.count()).where(AuditEvent.action == "encryption.reencrypted")
    assert db.scalar(done) == 3  # each run left its trace, committed
