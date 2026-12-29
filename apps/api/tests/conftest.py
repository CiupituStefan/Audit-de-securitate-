"""Test fixtures.

Tests run against a real PostgreSQL database (``CA_TEST_DATABASE_URL``), migrated
with Alembic once per session. Each test runs inside an outer transaction that is
rolled back afterwards, so application commits become SAVEPOINT releases and tests
stay isolated (the append-only audit log could not be truncated otherwise).

Sprint 06.1 (R27): the database is set up with the production role layout
(``app/db/roles.py``):

* the roles are bootstrapped and the migrations run as the owner role;
* the grants are applied;
* every application connection then runs ``SET ROLE <runtime role>``.

So the whole suite exercises the runtime role's privileges, not the login role's.
Tests that check a database trigger itself switch to the owner with
:func:`owner_role`. ``tests/test_db_roles.py`` logs in as the real runtime role on a
separate database.
"""

from __future__ import annotations

import os

os.environ.setdefault(
    "CA_TEST_DATABASE_URL",
    "postgresql+psycopg://cyberaudit:cyberaudit_dev@localhost:5432/cyberaudit_test",
)
os.environ["CA_DATABASE_URL"] = os.environ["CA_TEST_DATABASE_URL"]
# Sprint 06.1 (R27): role names used by the test database (cluster-wide roles).
TEST_ROLES = {
    "CA_DB_OWNER_ROLE": "ca_test_owner",
    "CA_DB_MIGRATOR_ROLE": "ca_test_migrator",
    "CA_DB_RUNTIME_ROLE": "ca_test_runtime",
    "CA_DB_WORKER_ROLE": "ca_test_worker",
}
os.environ.update(TEST_ROLES)
os.environ["CA_ENVIRONMENT"] = "test"
os.environ["CA_RATE_LIMIT_BACKEND"] = "memory"
os.environ["CA_COOKIE_SECURE"] = "false"
os.environ["CA_CELERY_TASK_ALWAYS_EAGER"] = "true"
# Sprint 06.1: render jobs run inline in the request session, in this process; PDF/A
# validation (veraPDF, ~3 s per file) is exercised by tests/test_report_pdfa.py and
# switched off elsewhere (the stored result then says NOT_EXECUTED).
os.environ["CA_REPORT_RENDER_MODE"] = "inline"
os.environ["CA_DISPOSAL_MODE"] = "inline"  # Sprint 12: in the request that approves a list
os.environ["CA_DATA_EXPORT_MODE"] = "inline"  # Sprint 18: in the request that asks
os.environ["CA_REPORT_RENDER_ISOLATION"] = "in_process"
os.environ.setdefault("CA_REPORT_PDFA_VALIDATION", "off")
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
from contextlib import contextmanager
from dataclasses import dataclass

import pyotp
import pytest
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Connection, event, text, update
from sqlalchemy.orm import Session

from alembic import command
from app.core.rate_limit import MemoryRateLimiter, get_rate_limiter
from app.core.rbac import OrganizationKind, Role
from app.core.security import hash_password
from app.db.session import get_db, get_engine
from app.main import create_app
from app.models import Membership, Organization, User

PASSWORD = "Correct-Horse-42!"
API = "/api/v1"


OWNER = TEST_ROLES["CA_DB_OWNER_ROLE"]
RUNTIME = TEST_ROLES["CA_DB_RUNTIME_ROLE"]


def test_role_names():  # type: ignore[no-untyped-def]
    from app.db.roles import RoleNames

    return RoleNames(
        owner=OWNER,
        migrator=TEST_ROLES["CA_DB_MIGRATOR_ROLE"],
        runtime=RUNTIME,
        worker=TEST_ROLES["CA_DB_WORKER_ROLE"],
    )


test_role_names.__test__ = False  # type: ignore[attr-defined]


def prepare_database(engine, roles) -> None:  # type: ignore[no-untyped-def]
    """Empty the schema, bootstrap the roles, migrate as the owner and apply the grants.

    The login role of ``engine`` acts as the administrator (database owner with
    CREATEROLE, or a superuser in CI) and becomes a member of the owner and runtime
    roles with SET only, so it can switch to them explicitly.
    """
    from app.db.roles import apply_grants, bootstrap_roles, ident

    with engine.begin() as conn:
        login = conn.scalar(text("SELECT current_user"))
        for name in roles.all():
            if not conn.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :n"), {"n": name}):
                conn.execute(text(f"CREATE ROLE {ident(name)} NOLOGIN"))
        for name in (roles.owner, roles.runtime, roles.worker):
            conn.execute(
                text(f"GRANT {ident(name)} TO {ident(login)} WITH INHERIT FALSE, SET TRUE")
            )
        # After the first run the owner role owns the database and the schema.
        db_owner = conn.scalar(
            text(
                "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = current_database()"
            )
        )
        if db_owner == roles.owner:
            conn.execute(text(f"SET ROLE {ident(roles.owner)}"))
        conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        conn.execute(text(f"CREATE SCHEMA public AUTHORIZATION {ident(roles.owner)}"))
        conn.execute(text("RESET ROLE"))
        bootstrap_roles(conn, engine.url.database, roles, passwords={})
        # The test administrator keeps CONNECT (a superuser would not need it).
        conn.execute(text(f"SET ROLE {ident(roles.owner)}"))
        conn.execute(
            text(f"GRANT CONNECT ON DATABASE {ident(engine.url.database)} TO {ident(login)}")
        )
        conn.execute(text("RESET ROLE"))
    cfg = Config(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
    cfg.attributes["database_url"] = engine.url.render_as_string(hide_password=False)
    command.upgrade(cfg, "head")
    with engine.begin() as conn:
        apply_grants(conn, roles)


@pytest.fixture(scope="session", autouse=True)
def _migrate() -> Iterator[None]:
    # Safety: the schema is dropped below, so only ever run against a *_test database.
    engine = get_engine()
    db_name = engine.url.database or ""
    if not db_name.endswith("_test"):
        pytest.exit(f"Refusing to run tests against non-test database {db_name!r}", returncode=2)
    prepare_database(engine, test_role_names())
    # From here on every application connection works with the runtime privileges.
    engine.dispose()
    event.listen(engine, "connect", _set_runtime_role)
    yield


def _set_runtime_role(dbapi_conn, _record) -> None:  # type: ignore[no-untyped-def]
    with dbapi_conn.cursor() as cur:
        cur.execute(f'SET ROLE "{RUNTIME}"')
    dbapi_conn.commit()


@contextmanager
def owner_role(db: Session) -> Iterator[None]:
    """Run statements as the owner role (to test a trigger itself, not the grants).

    A trigger protects the data even from the owner; the runtime role is already stopped
    earlier, by a missing privilege.
    """
    db.execute(text(f'SET ROLE "{OWNER}"'))
    try:
        yield
    finally:
        db.execute(text(f'SET ROLE "{RUNTIME}"'))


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
    limiter = get_rate_limiter()
    limiter.reset()
    if isinstance(limiter, MemoryRateLimiter):
        limiter.clear_flags()  # source locks, attack mode, known sources (R42)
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
        mfa: bool = True,
    ) -> User:
        """Sprint 06.4 (R34): MFA is mandatory for every account, so test users are
        enrolled by default (secret kept in ``TEST_MFA_SECRETS``; ``login`` and
        ``session_for`` then pass the real TOTP check). ``mfa=False`` gives a user who
        has not enrolled yet (enrolment-flow tests)."""
        generated = mfa_secret is None and mfa
        if generated:
            mfa_secret = pyotp.random_base32()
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
        if generated and mfa_secret:
            # Only fixture-generated secrets are used automatically; a test that passes
            # its own secret drives the MFA step itself, as before.
            TEST_MFA_SECRETS[user.id] = mfa_secret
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

    def put(self, path: str, **kw):  # type: ignore[no-untyped-def]
        return self.client.put(f"{API}{path}", headers=self.headers(), **kw)


def totp_now(secret: str) -> str:
    return str(pyotp.TOTP(secret).now())


TEST_MFA_SECRETS: dict[object, str] = {}


def _auto_mfa(db: Session, session: LoggedIn, user: User, mfa_secret: str | None) -> None:
    """Pass the MFA step with the user's real TOTP. The code of the current 30 s step may
    already have been used by an earlier login of the same test (replay protection), so
    the stored last-used step is cleared first; replay itself is tested in test_auth."""
    secret = mfa_secret or TEST_MFA_SECRETS.get(user.id)
    if not secret or session.body.get("status") != "mfa_required":
        return
    db.execute(update(User).where(User.id == user.id).values(mfa_last_used_step=None))
    db.flush()
    r = session.post("/auth/mfa/verify", json={"code": totp_now(secret)})
    assert r.status_code == 200, r.text
    session.body = r.json()


@pytest.fixture
def login(client: TestClient, db: Session) -> Callable[..., LoggedIn]:
    def _login(user: User, mfa_secret: str | None = None, *, verify_mfa: bool = True) -> LoggedIn:
        r = client.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
        assert r.status_code == 200, r.text
        session = LoggedIn(client, user, r.json())
        if verify_mfa:
            _auto_mfa(db, session, user, mfa_secret)
        return session

    return _login


@pytest.fixture
def session_for(app, db: Session) -> Callable[..., LoggedIn]:  # type: ignore[no-untyped-def]
    """Log a user in on a *separate* TestClient (several users in one test)."""

    def _session(user: User, mfa_secret: str | None = None, *, verify_mfa: bool = True) -> LoggedIn:
        own = TestClient(app, base_url="http://testserver")
        r = own.post(f"{API}/auth/login", json={"email": user.email, "password": PASSWORD})
        assert r.status_code == 200, r.text
        s = LoggedIn(own, user, r.json())
        if verify_mfa:
            _auto_mfa(db, s, user, mfa_secret)
        return s

    return _session
