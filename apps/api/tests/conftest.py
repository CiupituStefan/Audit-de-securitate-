"""Test fixtures.

Tests run against a real PostgreSQL database (``CA_TEST_DATABASE_URL``), migrated
with Alembic once per session. Each test runs inside an outer transaction that is
rolled back afterwards, so application commits become SAVEPOINT releases and tests
stay isolated (the append-only audit log could not be truncated otherwise).
"""

from __future__ import annotations

import os

os.environ.setdefault(
    "CA_TEST_DATABASE_URL",
    "postgresql+psycopg://cyberaudit:cyberaudit_dev@localhost:5432/cyberaudit_test",
)
os.environ["CA_DATABASE_URL"] = os.environ["CA_TEST_DATABASE_URL"]
os.environ["CA_ENVIRONMENT"] = "test"
os.environ["CA_RATE_LIMIT_BACKEND"] = "memory"
os.environ["CA_COOKIE_SECURE"] = "false"
os.environ["CA_CELERY_TASK_ALWAYS_EAGER"] = "true"
os.environ.pop("CA_SMTP_HOST", None)
# Uploaded documents go to a throw-away directory during tests.
import tempfile

os.environ["CA_STORAGE_BACKEND"] = "local"
os.environ["CA_STORAGE_LOCAL_DIR"] = tempfile.mkdtemp(prefix="cyberaudit-test-storage-")
# Sprint 03: uploads are scanned synchronously in tests. The real ClamAV engine is used
# when CA_TEST_CLAMD_HOST is set (CI); otherwise a protocol-compatible stand-in that
# flags the EICAR test file (tests/fake_clamd.py).
os.environ["CA_AV_SCAN_MODE"] = "inline"
os.environ["CA_AV_BACKEND"] = "clamd"
from tests.fake_clamd import FakeClamd

if os.environ.get("CA_TEST_CLAMD_HOST"):
    os.environ["CA_AV_CLAMD_HOST"] = os.environ["CA_TEST_CLAMD_HOST"]
    os.environ["CA_AV_CLAMD_PORT"] = os.environ.get("CA_TEST_CLAMD_PORT", "3310")
else:
    _fake_clamd = FakeClamd().start()
    os.environ["CA_AV_CLAMD_HOST"] = "127.0.0.1"
    os.environ["CA_AV_CLAMD_PORT"] = str(_fake_clamd.port)

import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass

import pyotp
import pytest
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Connection, text
from sqlalchemy.orm import Session

from alembic import command
from app.core.rate_limit import get_rate_limiter
from app.core.rbac import OrganizationKind, Role
from app.core.security import hash_password
from app.db.session import get_db, get_engine
from app.main import create_app
from app.models import Membership, Organization, User

PASSWORD = "Correct-Horse-42!"
API = "/api/v1"


@pytest.fixture(scope="session", autouse=True)
def _migrate() -> Iterator[None]:
    # Safety: the schema is dropped below, so only ever run against a *_test database.
    db_name = get_engine().url.database or ""
    if not db_name.endswith("_test"):
        pytest.exit(f"Refusing to run tests against non-test database {db_name!r}", returncode=2)
    cfg = Config(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
    with get_engine().begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public;"))
    command.upgrade(cfg, "head")
    yield


@pytest.fixture
def connection() -> Iterator[Connection]:
    conn = get_engine().connect()
    trans = conn.begin()
    try:
        yield conn
    finally:
        trans.rollback()
        conn.close()


@pytest.fixture
def db(connection: Connection) -> Iterator[Session]:
    session = Session(
        bind=connection,
        join_transaction_mode="create_savepoint",
        expire_on_commit=False,
        autoflush=False,
    )
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def app(db: Session):  # type: ignore[no-untyped-def]
    application = create_app()
    application.dependency_overrides[get_db] = lambda: db
    get_rate_limiter().reset()
    return application


@pytest.fixture
def client(app) -> TestClient:  # type: ignore[no-untyped-def]
    return TestClient(app, base_url="http://testserver")


@pytest.fixture
def make_org(db: Session) -> Callable[..., Organization]:
    def _make(
        kind: OrganizationKind = OrganizationKind.CLIENT, name: str | None = None
    ) -> Organization:
        slug = f"org-{uuid.uuid4().hex[:10]}"
        org = Organization(name=name or slug, slug=slug, kind=kind, country_code="RO")
        db.add(org)
        db.flush()
        return org

    return _make


@pytest.fixture
def make_user(db: Session) -> Callable[..., User]:
    def _make(
        org: Organization | None = None,
        role: Role | None = None,
        *,
        platform_admin: bool = False,
        locale: str = "ro",
        mfa_secret: str | None = None,
    ) -> User:
        user = User(
            email=f"u-{uuid.uuid4().hex[:10]}@example.com",
            full_name="Test User",
            password_hash=hash_password(PASSWORD),
            locale=locale,
            is_platform_admin=platform_admin,
        )
        if mfa_secret:
            from app.core import crypto

            user.mfa_enabled = True
            user.mfa_secret_encrypted = crypto.encrypt(mfa_secret)
        db.add(user)
        db.flush()
        if org is not None and role is not None:
            db.add(Membership(user_id=user.id, organization_id=org.id, role=role))
            db.flush()
        db.refresh(user)
        return user

    return _make


@dataclass
class LoggedIn:
    client: TestClient
    user: User
    body: dict  # type: ignore[type-arg]

    def headers(self) -> dict[str, str]:
        return {"X-CSRF-Token": self.client.cookies.get("ca_csrf") or ""}

    def post(self, path: str, **kw):  # type: ignore[no-untyped-def]
        return self.client.post(f"{API}{path}", headers=self.headers(), **kw)

    def patch(self, path: str, **kw):  # type: ignore[no-untyped-def]
        return self.client.patch(f"{API}{path}", headers=self.headers(), **kw)

    def get(self, path: str, **kw):  # type: ignore[no-untyped-def]
        return self.client.get(f"{API}{path}", **kw)


def totp_now(secret: str) -> str:
    return str(pyotp.TOTP(secret).now())


@pytest.fixture
def login(client: TestClient) -> Callable[..., LoggedIn]:
    def _login(user: User, mfa_secret: str | None = None) -> LoggedIn:
        r = client.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
        assert r.status_code == 200, r.text
        session = LoggedIn(client, user, r.json())
        if mfa_secret:
            r = session.post("/auth/mfa/verify", json={"code": totp_now(mfa_secret)})
            assert r.status_code == 200, r.text
            session.body = r.json()
        return session

    return _login


@pytest.fixture
def session_for(app) -> Callable[..., LoggedIn]:  # type: ignore[no-untyped-def]
    """Log a user in on a *separate* TestClient (several users in one test)."""

    def _session(user: User, mfa_secret: str | None = None) -> LoggedIn:
        own = TestClient(app, base_url="http://testserver")
        r = own.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
        assert r.status_code == 200, r.text
        s = LoggedIn(own, user, r.json())
        if mfa_secret:
            r = s.post("/auth/mfa/verify", json={"code": totp_now(mfa_secret)})
            assert r.status_code == 200, r.text
            s.body = r.json()
        return s

    return _session
