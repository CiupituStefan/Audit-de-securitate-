"""PostgreSQL role separation, checked with a real runtime-role login (Sprint 06.1, R27).

A separate database (``<test database>_roles_test``) is prepared with the production
procedure:

1. bootstrap the roles;
2. migrate as the owner;
3. apply the grants.

Every test in this module then connects by **logging in** as the runtime role. Nothing
runs as a superuser and nothing uses ``SET ROLE``. The normal report workflow runs
through that connection, and every attempt to get around the integrity mechanisms has
to fail.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.audit_domain import DocumentScanStatus
from app.core.config import get_settings
from app.core.library import Classification, DocType
from app.core.rbac import OrganizationKind
from app.db.base import Base
from app.db.roles import (
    APPEND_ONLY,
    CLASS_PRIVILEGES,
    TABLE_CLASSES,
    apply_grants,
    ident,
    privilege_problems,
    schema_tables,
)
from app.models import LibraryDocument, LibraryDocumentVersion, Organization
from app.services.storage import DocumentStore, Keyring, LocalStorage, new_key
from app.services.stored_files import keys, reencrypt
from tests.conftest import prepare_database, test_role_names
from tests.test_reports import (  # noqa: F401
    Rep,
    approved,
    cloud,
    confirm,
    eng,
    generate,
    new_report,
    privileged,
    rep,
    sandbox,
)

ROLES = test_role_names()


def _admin_url() -> Any:
    return make_url(os.environ["CA_TEST_DATABASE_URL"])


@pytest.fixture(scope="module")
def roles_db() -> Iterator[dict[str, Engine]]:
    base = _admin_url()
    name = f"{(base.database or 'cyberaudit_test').removesuffix('_test')}_roles_test"
    maintenance = create_engine(base.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with maintenance.connect() as conn:
        if not conn.scalar(text("SELECT 1 FROM pg_database WHERE datname = :n"), {"n": name}):
            conn.execute(text(f"CREATE DATABASE {ident(name)}"))
    maintenance.dispose()
    admin = create_engine(base.set(database=name))
    prepare_database(admin, ROLES)
    logins = (ROLES.runtime, ROLES.worker, ROLES.migrator)
    passwords = {r: secrets.token_urlsafe(24) for r in logins}
    with admin.begin() as conn:
        for role, password in passwords.items():
            literal = conn.scalar(text("SELECT quote_literal(:p)"), {"p": password})
            conn.execute(text(f"ALTER ROLE {ident(role)} LOGIN PASSWORD {literal}"))
    engines = {
        role: create_engine(base.set(database=name, username=role, password=pw))
        for role, pw in passwords.items()
    }
    engines["admin"] = admin
    yield engines
    for e in engines.values():
        e.dispose()


@pytest.fixture
def runtime(roles_db: dict[str, Engine]) -> Iterator[Connection]:
    conn = roles_db[ROLES.runtime].connect()
    trans = conn.begin()
    try:
        yield conn
    finally:
        trans.rollback()
        conn.close()


@pytest.fixture
def connection(runtime: Connection) -> Connection:
    """Override: the application session of these tests is the runtime login."""
    return runtime


def refused(conn: Connection, sql: str, **params: Any) -> str:
    nested = conn.begin_nested()
    with pytest.raises(DBAPIError) as exc:
        conn.execute(text(sql), params)
    nested.rollback()
    return str(exc.value.orig)


# --------------------------------------------------------------------------- identity


def test_login_is_the_runtime_role_and_has_no_excess_privileges(runtime: Connection) -> None:
    row = runtime.execute(text("SELECT session_user, current_user")).one()
    assert tuple(row) == (ROLES.runtime, ROLES.runtime)
    assert privilege_problems(runtime) == []
    flags = runtime.execute(
        text(
            "SELECT rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls "
            "FROM pg_roles WHERE rolname = current_user"
        )
    ).one()
    assert not any(flags)


def test_worker_login_has_no_excess_privileges(roles_db: dict[str, Engine]) -> None:
    with roles_db[ROLES.worker].connect() as conn:
        assert conn.scalar(text("SELECT session_user")) == ROLES.worker
        assert privilege_problems(conn) == []


def test_the_classification_covers_exactly_the_schema(runtime: Connection) -> None:
    assert schema_tables(runtime) == set(TABLE_CLASSES)


def test_runtime_owns_nothing(runtime: Connection) -> None:
    owned = runtime.scalar(
        text(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relowner = (SELECT oid FROM pg_roles "
            "WHERE rolname = current_user)"
        )
    )
    assert owned == 0
    owners = set(
        runtime.scalars(
            text(
                "SELECT DISTINCT pg_get_userbyid(c.relowner) FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public'"
            )
        )
    )
    assert owners == {ROLES.owner}


# --------------------------------------------------------------------------- negatives


@pytest.mark.parametrize("table", sorted(t for t, c in TABLE_CLASSES.items() if c == APPEND_ONLY))
def test_append_only_history_cannot_be_changed(runtime: Connection, table: str) -> None:
    column = next(iter(Base.metadata.tables[table].primary_key)).name
    for sql in (
        f"UPDATE {table} SET {column} = {column}",
        f"DELETE FROM {table}",
        f"TRUNCATE {table}",
    ):
        assert "permission denied" in refused(runtime, sql)


@pytest.mark.parametrize("table", ["report_versions", "report_signatures", "report_render_jobs"])
def test_state_tables_cannot_be_deleted_or_truncated(runtime: Connection, table: str) -> None:
    assert "permission denied" in refused(runtime, f"DELETE FROM {table}")
    assert "permission denied" in refused(runtime, f"TRUNCATE {table}")


@pytest.mark.parametrize(
    "sql",
    [
        "ALTER TABLE report_versions DISABLE TRIGGER report_versions_guard",
        "ALTER TABLE report_versions DISABLE TRIGGER ALL",
        "ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete",
        "DROP TRIGGER report_versions_guard ON report_versions",
        "DROP TRIGGER report_signatures_guard ON report_signatures",
        "CREATE TRIGGER evil BEFORE UPDATE ON report_versions FOR EACH ROW "
        "EXECUTE FUNCTION vuln_append_only_guard('id')",
        "ALTER TABLE report_versions DROP CONSTRAINT ck_report_versions_four_eyes",
        "ALTER TABLE report_versions ADD COLUMN evil text",
        "ALTER TABLE report_versions OWNER TO CURRENT_USER",
        "ALTER FUNCTION report_versions_guard() RENAME TO x",
        "CREATE OR REPLACE FUNCTION vuln_append_only_guard() RETURNS trigger "
        "LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$",
        "DROP FUNCTION report_versions_guard() CASCADE",
        "DROP TABLE audit_events",
        "CREATE TABLE evil (id int)",
        "CREATE TEMP TABLE evil (id int)",
        "CREATE SCHEMA evil",
        "CREATE FUNCTION public.evil() RETURNS int LANGUAGE sql AS 'SELECT 1'",
        "SET session_replication_role = replica",
        f"SET ROLE {ROLES.owner}",
        f"SET ROLE {ROLES.migrator}",
        "REINDEX TABLE report_versions",
        "VACUUM FULL report_versions",
        "COMMENT ON TABLE report_versions IS 'x'",
        "LOCK TABLE audit_events IN ACCESS EXCLUSIVE MODE",
    ],
)
def test_integrity_mechanisms_cannot_be_altered(runtime: Connection, sql: str) -> None:
    message = refused(runtime, sql) if not sql.startswith("VACUUM") else _vacuum(runtime, sql)
    assert any(
        word in message
        for word in ("permission denied", "must be owner", "must be superuser", "only table or")
    ), message


def _vacuum(runtime: Connection, sql: str) -> str:
    # VACUUM cannot run in a transaction block and, for a non-owner, only warns and skips.
    raw = runtime.engine.raw_connection()
    try:
        driver: Any = raw.driver_connection
        driver.autocommit = True
        notices: list[str] = []
        driver.add_notice_handler(lambda d: notices.append(d.message_primary or ""))
        driver.execute(sql)
        return " ".join(notices) or "no notice"
    finally:
        raw.invalidate()  # never return an autocommit connection to the pool


def test_runtime_cannot_grant_privileges(runtime: Connection) -> None:
    """Without the grant option PostgreSQL only warns; nothing may change."""
    acl = "SELECT relacl::text FROM pg_class WHERE oid = 'public.audit_events'::regclass"
    before = runtime.scalar(text(acl))
    runtime.execute(text("GRANT UPDATE, DELETE, TRUNCATE ON audit_events TO PUBLIC"))
    runtime.execute(text(f"GRANT UPDATE ON audit_events TO {ident(ROLES.worker)}"))
    assert runtime.scalar(text(acl)) == before
    assert not runtime.scalar(text("SELECT has_table_privilege('public.audit_events', 'UPDATE')"))


def test_role_privileges_match_the_classes_exactly(runtime: Connection) -> None:
    for table, cls in TABLE_CLASSES.items():
        for privilege in (
            "SELECT",
            "INSERT",
            "UPDATE",
            "DELETE",
            "TRUNCATE",
            "REFERENCES",
            "TRIGGER",
        ):
            has = runtime.scalar(
                text("SELECT has_table_privilege(:t, :p)"),
                {"t": f"public.{table}", "p": privilege},
            )
            assert has is (privilege in CLASS_PRIVILEGES[cls]), (table, privilege)


def test_functions_are_invoker_rights_with_a_fixed_search_path(runtime: Connection) -> None:
    rows = runtime.execute(
        text(
            "SELECT p.proname, p.prosecdef, p.proconfig, pg_get_userbyid(p.proowner) "
            "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'public'"
        )
    ).all()
    assert rows, "the integrity functions exist"
    for name, secdef, config, owner in rows:
        assert secdef is False, f"{name} is SECURITY DEFINER"
        assert config and "search_path=pg_catalog, public, pg_temp" in config, name
        assert owner == ROLES.owner, name
        assert not runtime.scalar(
            text(
                "SELECT has_function_privilege(p.oid, 'EXECUTE') FROM pg_proc p WHERE proname = :n"
            ),
            {"n": name},
        ), f"runtime may EXECUTE {name} directly"


# --------------------------------------------------------------------------- workflow as runtime


def test_report_workflow_runs_as_runtime_and_history_is_protected(
    rep: Rep, sandbox: None, runtime: Connection
) -> None:
    """The normal workflow works with the runtime privileges; the protected states don't move."""
    assert runtime.scalar(text("SELECT session_user")) == ROLES.runtime
    rid, v = approved(rep)
    vid = v["id"]
    # Self-approval through SQL: the four-eyes CHECK or the write-once trigger refuses.
    msg = refused(
        runtime,
        "UPDATE report_versions SET approved_by_user_id = generated_by_user_id WHERE id = :id",
        id=vid,
    )
    assert "permission denied" not in msg  # the runtime may UPDATE: the trigger/CHECK refuses
    # Changing an approved version: frozen.
    for sql in (
        "UPDATE report_versions SET auditor_conclusion = 'changed' WHERE id = :id",
        "UPDATE report_versions SET artifact_pdf_sha256 = repeat('0', 64) WHERE id = :id",
        "UPDATE report_versions SET status = 'PUBLISHED' WHERE id = :id",
        "UPDATE report_versions SET status = 'DRAFT' WHERE id = :id",
    ):
        assert "permission denied" not in refused(runtime, sql, id=vid)
    # Signed: still frozen, and the signature cannot be forged or removed.
    r = rep.e.lead.post(f"{rep.base}/{rid}/versions/{vid}/signature", json=confirm(rep, rid, vid))
    assert r.status_code == 200 and r.json()["status"] == "SIGNED", r.text
    for sql in (
        "UPDATE report_versions SET status = 'APPROVED' WHERE id = :id",
        "UPDATE report_signatures SET signature = 'forged' WHERE version_id = :id",
    ):
        assert "permission denied" not in refused(runtime, sql, id=vid)
    assert "permission denied" in refused(
        runtime, "DELETE FROM report_signatures WHERE version_id = :id", id=vid
    )
    # The application path for self-approval stays a 403 (author approving).
    rid2 = new_report(rep)
    v2 = generate(rep, rid2)
    r = rep.e.lead.post(
        f"{rep.base}/{rid2}/versions/{v2['id']}/transition", json={"action": "approve"}
    )
    assert r.status_code in (403, 409)


def test_grants_are_idempotent_and_refuse_unclassified_tables(roles_db: dict[str, Engine]) -> None:
    admin = roles_db["admin"]
    with admin.begin() as conn:
        first = apply_grants(conn, ROLES)
        second = apply_grants(conn, ROLES)
        assert first == second
    with admin.connect() as conn:
        trans = conn.begin()
        conn.execute(text(f"SET ROLE {ident(ROLES.owner)}"))
        conn.execute(text("CREATE TABLE unclassified_probe (id int)"))
        conn.execute(text("RESET ROLE"))
        with pytest.raises(RuntimeError, match="unclassified_probe"):
            apply_grants(conn, ROLES)
        trans.rollback()


def test_a_new_key_for_stored_files_works_with_the_migrator_login(
    roles_db: dict[str, Engine], monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    """Sprint 23: the login of the ``migrate`` service has no rights of its own; the command
    works as the owner of the tables, and the connection does not stay with that role."""
    settings = get_settings()
    monkeypatch.setattr(settings, "storage_local_dir", str(tmp_path))
    monkeypatch.setattr(settings, "db_owner_role", "")
    org, data = uuid.uuid4(), b"%PDF-1.4 roles"
    key = new_key(org, "library", "roles")
    old, new = os.urandom(32), os.urandom(32)
    DocumentStore(LocalStorage(str(tmp_path)), Keyring("k1", {"k1": old})).put(org, key, data)
    store = DocumentStore(LocalStorage(str(tmp_path)), Keyring("k2", {"k2": new, "k1": old}))
    admin, migrator = roles_db["admin"], roles_db[ROLES.migrator]
    document = uuid.uuid4()
    with admin.connect() as conn, conn.begin(), Session(conn) as db:
        db.execute(text(f"SET LOCAL ROLE {ident(ROLES.owner)}"))
        db.add(Organization(id=org, name="Roles", slug="roles-key", kind=OrganizationKind.CLIENT))
        db.flush()
        db.add(
            LibraryDocument(
                id=document,
                organization_id=org,
                number=1,
                title="Roles",
                doc_type=next(iter(DocType)),
                classification=next(iter(Classification)),
            )
        )
        db.flush()
        db.add(
            LibraryDocumentVersion(
                document_id=document,
                organization_id=org,
                number=1,
                filename="f.pdf",
                content_type="application/pdf",
                size_bytes=len(data),
                sha256=hashlib.sha256(data).hexdigest(),
                storage_key=key,
                scan_status=DocumentScanStatus.CLEAN,
            )
        )
        db.flush()
    # Not deleted afterwards: a version of a document cannot be. The schema is emptied when
    # this module starts.
    with pytest.raises(DBAPIError, match=r"permission denied|does not exist"):
        reencrypt.status(migrator, store)
    monkeypatch.setattr(settings, "db_owner_role", ROLES.owner)
    assert reencrypt.status(migrator, store).by_key == {"k1": 1}
    with pytest.raises(reencrypt.NotStartedError):  # no process was started with it yet
        reencrypt.reencrypt(migrator, store)
    with Session(roles_db[ROLES.runtime]) as db:  # what the API does when it starts
        keys.register(db, store.keyring)
        db.commit()
    done = reencrypt.reencrypt(migrator, store)
    assert done.moved == 1 and done.finished("k2")
    with migrator.connect() as conn:
        assert conn.scalar(text("SELECT current_user")) == ROLES.migrator
    only_new = DocumentStore(LocalStorage(str(tmp_path)), Keyring("k2", {"k2": new}))
    assert only_new.get(org, key) == data


def test_bootstrap_grants_connect_only_to_a_plain_backup_role(
    roles_db: dict[str, Engine],
) -> None:
    """Sprint 06.2 (R8): the bootstrap revokes CONNECT from PUBLIC; a configured backup
    login gets CONNECT back, and only if it cannot write or administer anything."""
    from app.db.roles import bootstrap_roles

    admin = roles_db["admin"]
    database = admin.url.database or ""
    ok, bad = f"ca_bk_ok_{secrets.token_hex(3)}", f"ca_bk_bad_{secrets.token_hex(3)}"
    conn = admin.connect()
    trans = conn.begin()  # rolled back: no role or grant survives the test
    try:
        conn.execute(text(f"CREATE ROLE {ident(ok)} LOGIN"))
        conn.execute(text(f"CREATE ROLE {ident(bad)} LOGIN CREATEDB"))
        done = bootstrap_roles(conn, database, ROLES, passwords={}, backup_role=ok)
        assert f"GRANT CONNECT ON DATABASE {ident(database)} TO {ident(ok)}" in done
        assert conn.scalar(
            text("SELECT has_database_privilege(:r, :d, 'CONNECT')"), {"r": ok, "d": database}
        )
        for role, reason in (
            (bad, "plain login"),
            ("ca_bk_missing", "does not exist"),
            (ROLES.runtime, "plain login"),
        ):
            nested = conn.begin_nested()
            with pytest.raises(ValueError, match=reason):
                bootstrap_roles(conn, database, ROLES, passwords={}, backup_role=role)
            nested.rollback()
        conn.execute(text(f"GRANT {ident(ROLES.worker)} TO {ident(ok)}"))
        with pytest.raises(ValueError, match="pg_read_all_data"):
            bootstrap_roles(conn, database, ROLES, passwords={}, backup_role=ok)
    finally:
        trans.rollback()
        conn.close()
