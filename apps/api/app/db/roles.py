"""PostgreSQL role separation (Sprint 06.1, risk R27).

Four roles, none of them a superuser:

* ``owner``: ``NOLOGIN``. Owns the database, the ``public`` schema and every table,
  sequence, function and trigger. Only it can run DDL or ``ALTER TABLE … DISABLE
  TRIGGER``.
* ``migrator``: ``LOGIN``. Member of ``owner`` with ``INHERIT FALSE`` and ``SET TRUE``,
  so it has no owner privileges until it runs ``SET ROLE owner``. Alembic does that
  (when ``CA_DB_OWNER_ROLE`` is set), and so do ``python -m app.cli db-grants`` and
  ``compliance-seed``.
* ``runtime`` (the API) and ``worker`` (Celery worker and beat): ``LOGIN``. They own
  nothing, have no ``CREATE`` on the schema and no ``TEMP``, and are not members of
  ``owner``. They get the per-table DML privileges listed in :data:`TABLE_CLASSES` and
  nothing else: never ``TRUNCATE``, ``TRIGGER`` or ``REFERENCES``.

Every table must have a class. :func:`apply_grants` refuses to run while a table is
unclassified, so a new table never receives privileges by accident. The tests check
that the classification matches the schema.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from sqlalchemy import Connection, text

# --- privilege classes --------------------------------------------------------------------

APPEND_ONLY = "append_only"  # history: rows are added, never changed (SELECT, INSERT)
NO_DELETE = "no_delete"  # workflow rows that change state but are never removed
READ_ONLY = "read_only"  # written by migrations only
DML = "dml"  # ordinary application data

CLASS_PRIVILEGES: dict[str, tuple[str, ...]] = {
    APPEND_ONLY: ("SELECT", "INSERT"),
    NO_DELETE: ("SELECT", "INSERT", "UPDATE"),
    READ_ONLY: ("SELECT",),
    DML: ("SELECT", "INSERT", "UPDATE", "DELETE"),
}

# Every table of the schema, explicitly. A database trigger also protects every
# APPEND_ONLY table and the report tables, so a missing privilege and a trigger are two
# independent barriers.
TABLE_CLASSES: dict[str, str] = {
    # history and evidence of decisions
    "audit_events": APPEND_ONLY,
    "audit_event_organizations": APPEND_ONLY,
    "risk_assessments": APPEND_ONLY,
    "vulnerability_match_events": APPEND_ONLY,
    "vulnerability_epss_scores": APPEND_ONLY,
    "cvss_context_assessments": APPEND_ONLY,
    "compliance_assessments": APPEND_ONLY,
    "reports": APPEND_ONLY,
    "report_version_events": APPEND_ONLY,
    "report_item_decisions": APPEND_ONLY,
    "report_render_job_events": APPEND_ONLY,
    "report_signature_events": APPEND_ONLY,
    "compliance_catalogs": APPEND_ONLY,
    "compliance_catalog_controls": APPEND_ONLY,
    "compliance_catalog_events": APPEND_ONLY,
    "compliance_mappings": APPEND_ONLY,
    "trusted_list_snapshots": APPEND_ONLY,
    "trusted_list_services": APPEND_ONLY,
    # Sprint 07: operations history and messages
    "audit_team_events": APPEND_ONLY,
    "calendar_event_history": APPEND_ONLY,
    "audit_task_events": APPEND_ONLY,
    "document_request_events": APPEND_ONLY,
    "remediation_events": APPEND_ONLY,
    "messages": APPEND_ONLY,
    "message_receipts": APPEND_ONLY,
    # Sprint 08: questionnaire history and published question -> control links
    "questionnaire_template_events": APPEND_ONLY,
    "questionnaire_events": APPEND_ONLY,
    "questionnaire_control_links": APPEND_ONLY,
    # Sprint 09: risk history, every rating ever given
    "risk_methodology_events": APPEND_ONLY,
    "risk_events": APPEND_ONLY,
    "risk_ratings": APPEND_ONLY,
    # Sprint 10: library history and reviews (the latest review is current)
    "library_events": APPEND_ONLY,
    "library_reviews": APPEND_ONLY,
    # Sprint 11: contestation history
    "contestation_events": APPEND_ONLY,
    # Sprint 12: every step of a policy, a hold and a disposal list
    "retention_events": APPEND_ONLY,
    # Sprint 13: every step of a single sign-on connection and of a linked identity
    "sso_events": APPEND_ONLY,
    # Sprint 14: what each audit concluded, and every step of a followed risk
    "client_risk_assessments": APPEND_ONLY,
    "client_risk_events": APPEND_ONLY,
    # Sprint 16: what each audit left to fix, what a team verified, every step of an entry
    "client_fix_occurrences": APPEND_ONLY,
    "client_fix_verifications": APPEND_ONLY,
    "client_fix_events": APPEND_ONLY,
    # Sprint 17: the list an audit works with, and what each conclusion rests on
    "audit_control_lists": APPEND_ONLY,
    "compliance_assessment_sources": APPEND_ONLY,
    # Sprint 18: every step and every download of a client's data export
    "data_export_events": APPEND_ONLY,
    # Sprint 19: what a person who left handed over, every step of a removal
    "membership_departures": APPEND_ONLY,
    "person_removal_events": APPEND_ONLY,
    # state machines guarded by triggers: updated, never deleted
    "report_versions": NO_DELETE,
    "storage_keys": NO_DELETE,  # Sprint 23: names of keys, marked when no file needs them
    "report_signatures": NO_DELETE,
    "report_render_jobs": NO_DELETE,
    "report_signer_profiles": NO_DELETE,  # revoked once, never deleted (trigger)
    # Sprint 07: workflow rows (status changes), never deleted
    "calendar_events": NO_DELETE,  # cancelled, never deleted
    "audit_tasks": NO_DELETE,  # cancelled, never deleted
    "document_requests": NO_DELETE,
    "operation_files": NO_DELETE,  # scan status / purge marker; content purged by key
    "conversations": NO_DELETE,
    # Sprint 08: templates are archived, versions frozen (trigger), questionnaires
    # cancelled, answers cleared: never deleted
    "questionnaire_templates": NO_DELETE,
    "questionnaire_template_versions": NO_DELETE,
    "audit_questionnaires": NO_DELETE,
    "questionnaire_answers": NO_DELETE,
    # Sprint 09: methodologies archived, versions frozen (trigger), risks closed,
    # sources unlinked (removed_at), acceptances withdrawn: never deleted
    "risk_methodologies": NO_DELETE,
    "risk_methodology_versions": NO_DELETE,
    "risk_registers": NO_DELETE,
    "audit_risks": NO_DELETE,
    "risk_sources": NO_DELETE,
    "risk_acceptances": NO_DELETE,
    "risk_client_updates": NO_DELETE,
    # Sprint 10: documents archived, versions frozen (trigger), shares revoked, links
    # removed (removed_at): never deleted
    "library_documents": NO_DELETE,
    "library_document_versions": NO_DELETE,
    "library_shares": NO_DELETE,
    "library_evidence_links": NO_DELETE,
    # Sprint 11: contestations withdrawn or decided (trigger-frozen), never deleted
    "finding_contestations": NO_DELETE,
    "contestation_documents": NO_DELETE,
    # Sprint 12: policies replaced, holds released, lists closed (trigger-frozen)
    "retention_policies": NO_DELETE,
    "legal_holds": NO_DELETE,
    "disposal_lists": NO_DELETE,
    "disposal_items": NO_DELETE,
    # Sprint 13: connections closed, identities removed (trigger-frozen), never deleted
    "sso_connections": NO_DELETE,
    "sso_identities": NO_DELETE,
    # Sprint 14: entries closed or merged, shares ended, notes frozen (trigger)
    "client_risks": NO_DELETE,
    "client_risk_updates": NO_DELETE,
    "client_risk_shares": NO_DELETE,
    # Sprint 16: entries verified, shares ended, notes frozen (trigger)
    "client_fixes": NO_DELETE,
    "client_fix_updates": NO_DELETE,
    "client_fix_shares": NO_DELETE,
    # Sprint 17: an offer is withdrawn, never deleted (trigger)
    "control_list_offers": NO_DELETE,
    # Sprint 18: exports end, parts are erased from the store, plans closed (trigger)
    "data_exports": NO_DELETE,
    "data_export_parts": NO_DELETE,
    "relationship_endings": NO_DELETE,
    # Sprint 19: a removal is asked, prepared, approved and done once (trigger)
    "person_removals": NO_DELETE,
    # Sprint 21: who had the right of platform administrator, and by whose decision
    "platform_admin_grants": NO_DELETE,
    # written by migrations only
    "alembic_version": READ_ONLY,
    # R27 watchdog baselines: recorded by the migrator (db-grants), never by the
    # application, so application credentials cannot rewrite what is compared against.
    "db_integrity_baselines": READ_ONLY,
    "security_log_state": READ_ONLY,
    "risk_models": NO_DELETE,  # created and activated by platform admins; trigger-frozen
    # ordinary application data
    "agent_log_receipts": DML,  # Sprint 06.4: dedup of agent logs, purged after 30 days
    "agent_registration_tokens": DML,
    "agent_request_nonces": DML,
    "agents": DML,
    "asset_criticality_history": DML,
    "asset_software": DML,
    "assets": DML,
    "calendar_event_attendees": DML,  # Sprint 07: replaced when an event is rescheduled
    "audit_authorizations": DML,
    "audit_scope_versions": DML,
    "audit_team_members": DML,
    "audits": DML,
    "authorization_assets": DML,
    "authorization_documents": DML,
    "domain_verification_checks": DML,
    "domain_verifications": DML,
    "email_changes": DML,  # Sprint 21: requests to change an address, purged after a term
    "email_suppressions": DML,  # Sprint 06.4: bounces/complaints (lifted, never deleted)
    "emergency_stops": DML,
    "feed_sync_runs": DML,
    "ip_range_attestations": DML,
    "memberships": DML,
    "mfa_recovery_codes": DML,
    "notification_preferences": DML,
    "notifications": DML,
    "organizations": DML,
    "profile_consents": DML,
    "provider_client_links": DML,
    "remediations": DML,
    "report_signing_policies": DML,
    "software_inventory_collections": DML,
    "sso_active_domains": DML,  # Sprint 13: domains of the connections in use
    "sso_attempts": DML,  # sign-ins in progress, purged daily
    "technical_evidence": DML,
    "technical_finding_evidence": DML,
    "technical_findings": DML,
    "technical_task_events": DML,
    "technical_tasks": DML,
    "user_key_challenges": DML,  # Sprint 22: answered once, or purged
    "user_keys": DML,
    "user_sessions": DML,
    "user_tokens": DML,
    "users": DML,
    # Sprint 23: the last check of each stored file, removed with the file.
    "stored_file_checks": DML,
    "vulnerabilities": DML,
    "vulnerability_cpe_ranges": DML,
    "vulnerability_cvss_metrics": DML,
    "vulnerability_documents": DML,
    "vulnerability_exceptions": DML,
    "vulnerability_history": DML,
    "vulnerability_match_findings": DML,
    "vulnerability_matches": DML,
    "vulnerability_retests": DML,
}

_IDENT = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def ident(name: str) -> str:
    """Validate a role or database name and quote it (names come from configuration)."""
    if not _IDENT.match(name):
        raise ValueError(f"invalid PostgreSQL identifier: {name!r}")
    return f'"{name}"'


@dataclass(frozen=True)
class RoleNames:
    owner: str
    migrator: str
    runtime: str
    worker: str

    def all(self) -> tuple[str, str, str, str]:
        return (self.owner, self.migrator, self.runtime, self.worker)

    def login_roles(self) -> tuple[str, str, str]:
        return (self.migrator, self.runtime, self.worker)


def _role_exists(conn: Connection, name: str) -> bool:
    return bool(conn.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :n"), {"n": name}))


def _quote_literal(conn: Connection, value: str) -> str:
    return str(conn.scalar(text("SELECT quote_literal(:v)"), {"v": value}))


def bootstrap_roles(
    admin: Connection,
    database: str,
    roles: RoleNames,
    passwords: dict[str, str | None],
    backup_role: str | None = None,
) -> list[str]:
    """Create or align the roles and the database ownership (admin connection to ``database``).

    Idempotent. ``passwords`` maps login role names to a password, or to ``None`` to leave
    the current password unchanged. ``backup_role`` names an existing read-only backup
    login (created by the database platform with ``pg_read_all_data``): it only receives
    CONNECT, which the bootstrap otherwise revokes from PUBLIC. Returns the statements
    that were run, with passwords masked, for the operator's log.
    """
    done: list[str] = []

    def run(sql: str, shown: str | None = None) -> None:
        admin.execute(text(sql))
        done.append(shown or sql)

    if roles.owner in roles.login_roles() or len(set(roles.all())) != 4:
        raise ValueError("the four roles must be distinct")
    for name in roles.all():
        q = ident(name)
        login = name != roles.owner
        if not _role_exists(admin, name):
            # Defaults: NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS.
            run(f"CREATE ROLE {q} {'LOGIN' if login else 'NOLOGIN'} NOINHERIT")
        flags = admin.execute(
            text(
                "SELECT rolcanlogin, rolinherit, rolsuper, rolcreatedb, rolcreaterole, "
                "rolreplication, rolbypassrls FROM pg_roles WHERE rolname = :n"
            ),
            {"n": name},
        ).one()
        fix = [
            kw
            for cond, kw in (
                (flags.rolcanlogin != login, "LOGIN" if login else "NOLOGIN"),
                (flags.rolinherit, "NOINHERIT"),
                (flags.rolsuper, "NOSUPERUSER"),
                (flags.rolcreatedb, "NOCREATEDB"),
                (flags.rolcreaterole, "NOCREATEROLE"),
                (flags.rolreplication, "NOREPLICATION"),
                (flags.rolbypassrls, "NOBYPASSRLS"),
            )
            if cond
        ]
        if fix:
            run(f"ALTER ROLE {q} {' '.join(fix)}")
        password = passwords.get(name)
        if password and name != roles.owner:
            run(
                f"ALTER ROLE {q} PASSWORD {_quote_literal(admin, password)}",
                f"ALTER ROLE {q} PASSWORD '***'",
            )
    owner, migrator = ident(roles.owner), ident(roles.migrator)
    runtime, worker = ident(roles.runtime), ident(roles.worker)
    # The migrator may become the owner, explicitly; it inherits nothing.
    run(f"GRANT {owner} TO {migrator} WITH INHERIT FALSE, SET TRUE")
    # The runtime roles must never be able to become the owner or each other.
    for member in (roles.runtime, roles.worker):
        for target in (roles.owner, roles.migrator):
            if admin.scalar(
                text(
                    "SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid "
                    "JOIN pg_roles u ON u.oid = m.member WHERE r.rolname = :t AND u.rolname = :m"
                ),
                {"t": target, "m": member},
            ):
                run(f"REVOKE {ident(target)} FROM {ident(member)}")
    # A non-superuser administrator (CREATEROLE, e.g. a managed PostgreSQL service) can
    # only give objects to a role it may SET to; it gets that, explicitly, never INHERIT.
    admin_login = str(admin.scalar(text("SELECT session_user")))
    admin_super = bool(
        admin.scalar(text("SELECT rolsuper FROM pg_roles WHERE rolname = session_user"))
    )
    if not admin_super:
        run(f"GRANT {owner} TO {ident(admin_login)} WITH INHERIT FALSE, SET TRUE")
    # Ownership first, as the administrator; then the grants, as the owner (grantor =
    # owner, and it also works for a non-superuser administrator in development/tests).
    db = ident(database)
    done.extend(reassign_objects(admin, roles.owner))
    run(f"ALTER SCHEMA public OWNER TO {owner}")
    run(f"ALTER DATABASE {db} OWNER TO {owner}")
    run(f"SET ROLE {owner}")
    run("REVOKE ALL ON SCHEMA public FROM PUBLIC")
    run(f"GRANT USAGE ON SCHEMA public TO {runtime}, {worker}")
    run(f"REVOKE ALL ON DATABASE {db} FROM PUBLIC")
    run(f"GRANT CONNECT ON DATABASE {db} TO {migrator}, {runtime}, {worker}")
    if backup_role:
        _check_backup_role(admin, backup_role, roles)
        run(f"GRANT CONNECT ON DATABASE {db} TO {ident(backup_role)}")
    if not admin_super:
        # Otherwise the administrator could no longer reconnect to re-run the bootstrap.
        run(f"GRANT CONNECT ON DATABASE {db} TO {ident(admin_login)}")
    run("RESET ROLE")
    return done


def _check_backup_role(conn: Connection, name: str, roles: RoleNames) -> None:
    """The backup login must exist and must not be able to write or administer."""
    row = conn.execute(
        text(
            "SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolreplication,"
            " rolcanlogin FROM pg_roles WHERE rolname = :n"
        ),
        {"n": name},
    ).one_or_none()
    if row is None:
        raise ValueError(f"backup role {name} does not exist (create it first)")
    if name in roles.all() or any(row[:5]) or not row[5]:
        raise ValueError(
            f"backup role {name} must be a plain login role, separate from the platform roles"
        )
    writer = conn.scalar(
        text(
            "SELECT count(*) FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid"
            " JOIN pg_roles r ON r.oid = m.member WHERE r.rolname = :n"
            " AND g.rolname <> 'pg_read_all_data'"
        ),
        {"n": name},
    )
    if writer:
        raise ValueError(f"backup role {name} may only be a member of pg_read_all_data")


def reassign_objects(conn: Connection, owner: str) -> list[str]:
    """Give every object of the ``public`` schema to ``owner`` (upgrade from one role)."""
    rows = conn.execute(
        text(
            """
            SELECT CASE c.relkind WHEN 'S' THEN 'SEQUENCE' WHEN 'v' THEN 'VIEW'
                   WHEN 'm' THEN 'MATERIALIZED VIEW' ELSE 'TABLE' END,
                   quote_ident(c.relname)
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'S', 'v', 'm')
              AND pg_get_userbyid(c.relowner) <> :o
              AND NOT (c.relkind = 'S' AND EXISTS (
                  SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype IN ('a', 'i')))
            UNION ALL
            SELECT 'FUNCTION', p.oid::regprocedure::text
            FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'public' AND pg_get_userbyid(p.proowner) <> :o
            UNION ALL
            SELECT 'TYPE', quote_ident(t.typname)
            FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
            WHERE n.nspname = 'public' AND t.typtype IN ('e', 'd')
              AND pg_get_userbyid(t.typowner) <> :o
            """
        ),
        {"o": owner},
    ).all()
    done = []
    for kind, name in rows:
        sql = f"ALTER {kind} public.{name} OWNER TO {ident(owner)}"
        if kind == "FUNCTION":
            sql = f"ALTER FUNCTION {name} OWNER TO {ident(owner)}"
        conn.execute(text(sql))
        done.append(sql)
    return done


def schema_tables(conn: Connection) -> set[str]:
    return set(
        conn.scalars(
            text(
                "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')"
            )
        )
    )


def unclassified_tables(conn: Connection) -> set[str]:
    return schema_tables(conn) - set(TABLE_CLASSES)


def apply_grants(conn: Connection, roles: RoleNames) -> list[str]:
    """Reset the runtime and worker privileges to exactly what :data:`TABLE_CLASSES` says.

    Runs as the owner (``SET ROLE owner`` first). Idempotent; call it after every
    migration.
    """
    missing = unclassified_tables(conn)
    if missing:
        raise RuntimeError(f"tables without a privilege class: {sorted(missing)}")
    owner = ident(roles.owner)
    current = conn.scalar(text("SELECT current_user"))
    if current != roles.owner:
        conn.execute(text(f"SET ROLE {owner}"))
    grantees = f"{ident(roles.runtime)}, {ident(roles.worker)}"
    done = [
        f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, {grantees}",
        f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, {grantees}",
        f"REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC, {grantees}",
        f"REVOKE CREATE ON SCHEMA public FROM PUBLIC, {grantees}",
    ]
    present = schema_tables(conn)
    for table, cls in sorted(TABLE_CLASSES.items()):
        if table not in present:
            continue
        privileges = ", ".join(CLASS_PRIVILEGES[cls])
        done.append(f"GRANT {privileges} ON TABLE public.{ident(table)} TO {grantees}")
    # Sequences behind serial / identity columns (nextval needs USAGE).
    done.append(f"GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {grantees}")
    for sql in done:
        conn.execute(text(sql))
    if current != roles.owner:
        conn.execute(text("RESET ROLE"))
    return done


def harden_functions(conn: Connection) -> list[str]:
    """Pin ``search_path`` on every function of the schema (no hijacking through objects
    created earlier in the path). Migrations call this; it is idempotent."""
    rows = conn.scalars(
        text(
            "SELECT p.oid::regprocedure::text FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public'"
        )
    ).all()
    done = []
    for sig in rows:
        sql = f"ALTER FUNCTION {sig} SET search_path = pg_catalog, public, pg_temp"
        conn.execute(text(sql))
        done.append(sql)
    return done


# --- self-check ---------------------------------------------------------------------------


def privilege_problems(conn: Connection) -> list[str]:
    """What the role of this connection could do beyond normal operation.

    An empty list means: not a superuser, owns nothing in the database, cannot create
    objects, cannot become another role with more privileges, holds no TRUNCATE / TRIGGER
    / REFERENCES privilege and cannot change protected history.
    """
    problems: list[str] = []
    me: dict[str, Any] = dict(
        conn.execute(
            text(
                "SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolreplication, "
                "rolbypassrls FROM pg_roles WHERE rolname = current_user"
            )
        )
        .mappings()
        .one()
    )
    for flag in ("rolsuper", "rolcreaterole", "rolcreatedb", "rolreplication", "rolbypassrls"):
        if me[flag]:
            problems.append(f"role attribute {flag}")
    owned = conn.scalar(
        text(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND pg_has_role(current_user, c.relowner, 'USAGE')"
        )
    )
    if owned:
        problems.append(f"owns or inherits ownership of {owned} relations")
    if conn.scalar(
        text(
            "SELECT pg_has_role(current_user, nspowner, 'USAGE') "
            "FROM pg_namespace WHERE nspname = 'public'"
        )
    ):
        problems.append("owns the public schema")
    if conn.scalar(text("SELECT has_schema_privilege('public', 'CREATE')")):
        problems.append("CREATE on schema public")
    if conn.scalar(text("SELECT has_database_privilege(current_database(), 'CREATE')")):
        problems.append("CREATE on the database")
    if conn.scalar(text("SELECT has_database_privilege(current_database(), 'TEMP')")):
        problems.append("TEMP on the database")
    if conn.scalar(
        text(
            "SELECT pg_has_role(current_user, datdba, 'USAGE') FROM pg_database "
            "WHERE datname = current_database()"
        )
    ):
        problems.append("owns the database")
    # Membership in any role that may SET to a more privileged role.
    others = conn.scalars(
        text(
            "SELECT r.rolname FROM pg_roles r WHERE r.rolname <> current_user "
            "AND r.rolname NOT LIKE 'pg\\_%' AND pg_has_role(current_user, r.oid, 'MEMBER')"
        )
    ).all()
    if others:
        problems.append(f"member of roles {sorted(others)}")
    for table in sorted(schema_tables(conn)):
        for privilege in ("TRUNCATE", "TRIGGER", "REFERENCES"):
            if conn.scalar(
                text("SELECT has_table_privilege(:t, :p)"), {"t": f"public.{table}", "p": privilege}
            ):
                problems.append(f"{privilege} on {table}")
        cls = TABLE_CLASSES.get(table)
        if cls is None:
            problems.append(f"unclassified table {table}")
            continue
        allowed = set(CLASS_PRIVILEGES[cls])
        for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            has = conn.scalar(
                text("SELECT has_table_privilege(:t, :p)"), {"t": f"public.{table}", "p": privilege}
            )
            if has and privilege not in allowed:
                problems.append(f"{privilege} on {table} (class {cls})")
    return problems


def roles_from_settings(settings: Any) -> RoleNames | None:
    if not settings.db_owner_role:
        return None
    return RoleNames(
        owner=settings.db_owner_role,
        migrator=settings.db_migrator_role,
        runtime=settings.db_runtime_role,
        worker=settings.db_worker_role,
    )
