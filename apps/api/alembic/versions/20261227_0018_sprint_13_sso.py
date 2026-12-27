"""Sprint 13: single sign-on with OpenID Connect, per organisation.

New tables: ``sso_connections`` and ``sso_identities`` (trigger ``sso_guard``: no DELETE,
what was approved is frozen), ``sso_active_domains`` (one active connection per domain),
``sso_attempts`` (sign-ins in progress) and the append-only ``sso_events``.
``notifications.organization_id`` lets a session limited to one organisation show only
that organisation's notifications.
``user_sessions`` records how the person signed in and, for SSO, the only organisation the
session opens. ``organizations.sso_required`` is false for every existing organisation.

``users.idp_issuer`` and ``users.idp_subject`` go away: no code ever wrote them and they
allowed one identity per person. The upgrade stops if any row uses them.

The downgrade drops connections and linked identities and closes every SSO session, which
would otherwise open all the person's organisations. People then sign in with a password;
who never had one uses "forgot password".

Revision ID: 0018
Revises: 0017
Create Date: 2026-12-27 03:11:05.533773

"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0018"
down_revision: str | Sequence[str] | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

GUARDED = ("sso_connections", "sso_identities")

# Fixed search_path, invoker rights (see tests/test_db_roles.py).
GUARD = """
CREATE FUNCTION sso_guard() RETURNS trigger AS $$
DECLARE
    o jsonb;
    n jsonb;
    users text[] := ARRAY['author_user_id', 'tested_by_user_id', 'approved_by_user_id',
                          'closed_by_user_id', 'removed_by_user_id'];
    may_change text[];
    phase text;
    col text;
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION '% rows are never deleted', TG_TABLE_NAME
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    n := to_jsonb(NEW);
    IF TG_OP = 'INSERT' THEN
        IF n ->> 'status' <> 'DRAFT' THEN
            RAISE EXCEPTION 'a connection starts as a draft'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    o := to_jsonb(OLD);
    -- ON DELETE SET NULL of a user account is the only change always allowed.
    IF (n - users) = (o - users) THEN
        FOREACH col IN ARRAY users LOOP
            IF n ->> col IS DISTINCT FROM o ->> col AND n ->> col IS NOT NULL THEN
                RAISE EXCEPTION '% cannot be reassigned', TG_TABLE_NAME
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
        END LOOP;
        RETURN NEW;
    END IF;
    IF TG_TABLE_NAME = 'sso_identities' THEN
        phase := CASE WHEN o ->> 'removed_at' IS NULL THEN 'linked' ELSE 'removed' END;
    ELSE
        phase := o ->> 'status';
    END IF;
    may_change := CASE TG_TABLE_NAME || ':' || phase
        WHEN 'sso_connections:DRAFT' THEN ARRAY['status', 'display_name', 'issuer',
            'client_id', 'client_secret_encrypted', 'secret_expires_on', 'domains',
            'sso_required', 'author_user_id', 'tested_at', 'tested_by_user_id',
            'last_test_error', 'approved_by_user_id', 'approved_at', 'closed_by_user_id',
            'closed_at', 'version']
        WHEN 'sso_connections:ACTIVE' THEN ARRAY['status', 'client_secret_encrypted',
            'closed_by_user_id', 'closed_at', 'version']
        WHEN 'sso_identities:linked' THEN ARRAY['last_login_at', 'removed_at',
            'removed_by_user_id']
        ELSE ARRAY[]::text[]
    END;
    IF (n - may_change) IS DISTINCT FROM (o - may_change) THEN
        RAISE EXCEPTION '% (%) is frozen', TG_TABLE_NAME, phase
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF phase = 'ACTIVE' AND n ->> 'client_secret_encrypted' IS NOT NULL
       AND n ->> 'client_secret_encrypted' IS DISTINCT FROM o ->> 'client_secret_encrypted' THEN
        RAISE EXCEPTION 'the secret of an approved connection cannot change'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- What was tested is what is approved.
    IF phase = 'DRAFT' AND n ->> 'status' = 'ACTIVE' AND (
        (n - ARRAY['status', 'approved_by_user_id', 'approved_at', 'version'])
        IS DISTINCT FROM (o - ARRAY['status', 'approved_by_user_id', 'approved_at', 'version'])
    ) THEN
        RAISE EXCEPTION 'a connection cannot be edited while it is approved'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF n ->> 'status' IS DISTINCT FROM o ->> 'status' AND NOT (
        CASE phase
            WHEN 'DRAFT' THEN n ->> 'status' IN ('ACTIVE', 'DISCARDED')
            WHEN 'ACTIVE' THEN n ->> 'status' IN ('REPLACED', 'DISABLED')
            ELSE false
        END
    ) THEN
        RAISE EXCEPTION 'a connection cannot go from % to %', phase, n ->> 'status'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""

DOMAIN_GUARD = """
CREATE FUNCTION sso_domain_guard() RETURNS trigger AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM sso_connections c
        WHERE c.id = NEW.connection_id AND c.organization_id = NEW.organization_id
          AND c.status = 'ACTIVE' AND c.domains ? NEW.domain
    ) THEN
        RAISE EXCEPTION 'the domain is not part of an active connection'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""


def upgrade() -> None:
    """Upgrade schema."""
    used = (
        op.get_bind()
        .execute(
            sa.text(
                "SELECT count(*) FROM users WHERE idp_issuer IS NOT NULL OR idp_subject IS NOT NULL"
            )
        )
        .scalar_one()
    )
    if used:
        raise RuntimeError(
            f"{used} users have idp_issuer / idp_subject set, which no release ever wrote: "
            "check them before this upgrade drops the columns"
        )
    # ### commands auto generated by Alembic - please adjust! ###
    op.create_table(
        "sso_connections",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "DRAFT",
                "ACTIVE",
                "REPLACED",
                "DISABLED",
                "DISCARDED",
                name="sso_connection_status",
                native_enum=False,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("display_name", sa.String(length=100), nullable=False),
        sa.Column("issuer", sa.String(length=500), nullable=False),
        sa.Column("client_id", sa.String(length=300), nullable=False),
        sa.Column("client_secret_encrypted", sa.String(length=4000), nullable=True),
        sa.Column("secret_expires_on", sa.Date(), nullable=True),
        sa.Column("domains", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("sso_required", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("author_user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("tested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("tested_by_user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "last_test_error",
            sa.Enum(
                "cancelled",
                "attempt_invalid",
                "connection_changed",
                "address_refused",
                "provider_unavailable",
                "provider_invalid",
                "code_refused",
                "token_invalid",
                "email_missing",
                "email_unverified",
                "email_domain",
                "account_refused",
                name="sso_error",
                native_enum=False,
                length=32,
            ),
            nullable=True,
        ),
        sa.Column("approved_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "(approved_at IS NOT NULL) = (status IN ('ACTIVE', 'REPLACED', 'DISABLED'))",
            name=op.f("ck_sso_connections_approved_when_used"),
        ),
        sa.CheckConstraint(
            "(client_secret_encrypted IS NOT NULL) = (status IN ('DRAFT', 'ACTIVE'))",
            name=op.f("ck_sso_connections_secret_erased"),
        ),
        sa.CheckConstraint(
            "(closed_at IS NOT NULL) = (status IN ('REPLACED', 'DISABLED', 'DISCARDED'))",
            name=op.f("ck_sso_connections_closed_when_final"),
        ),
        sa.CheckConstraint(
            "approved_at IS NULL OR tested_at IS NOT NULL",
            name=op.f("ck_sso_connections_tested_first"),
        ),
        sa.CheckConstraint(
            "approved_by_user_id IS NULL OR approved_by_user_id IS DISTINCT FROM author_user_id",
            name=op.f("ck_sso_connections_four_eyes"),
        ),
        sa.ForeignKeyConstraint(
            ["approved_by_user_id"],
            ["users.id"],
            name=op.f("fk_sso_connections_approved_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["author_user_id"],
            ["users.id"],
            name=op.f("fk_sso_connections_author_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["closed_by_user_id"],
            ["users.id"],
            name=op.f("fk_sso_connections_closed_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_sso_connections_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tested_by_user_id"],
            ["users.id"],
            name=op.f("fk_sso_connections_tested_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sso_connections")),
        sa.UniqueConstraint("organization_id", "number", name="uq_sso_connections_number"),
    )
    op.create_index(
        "uq_sso_connections_active",
        "sso_connections",
        ["organization_id"],
        unique=True,
        postgresql_where=sa.text("status = 'ACTIVE'"),
    )
    op.create_index(
        "uq_sso_connections_draft",
        "sso_connections",
        ["organization_id"],
        unique=True,
        postgresql_where=sa.text("status = 'DRAFT'"),
    )
    op.create_table(
        "sso_events",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("subject_id", sa.Uuid(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(length=40), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column("actor_side", sa.String(length=10), nullable=False),
        sa.Column("from_status", sa.String(length=32), nullable=True),
        sa.Column("to_status", sa.String(length=32), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name=op.f("fk_sso_events_actor_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_sso_events_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sso_events")),
    )
    op.create_index(
        "ix_sso_events_org", "sso_events", ["organization_id", "created_at"], unique=False
    )
    op.create_index("ix_sso_events_subject", "sso_events", ["subject_id"], unique=False)
    op.create_table(
        "sso_identities",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("issuer", sa.String(length=500), nullable=False),
        sa.Column("subject", sa.String(length=255), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column(
            "method",
            sa.Enum(
                "invitation", "confirmed", name="sso_link_method", native_enum=False, length=32
            ),
            nullable=False,
        ),
        sa.Column(
            "linked_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("removed_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_sso_identities_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["removed_by_user_id"],
            ["users.id"],
            name=op.f("fk_sso_identities_removed_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_sso_identities_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sso_identities")),
    )
    op.create_index("ix_sso_identities_user_id", "sso_identities", ["user_id"], unique=False)
    op.create_index(
        "uq_sso_identities_subject",
        "sso_identities",
        ["organization_id", "issuer", "subject"],
        unique=True,
        postgresql_where=sa.text("removed_at IS NULL"),
    )
    op.create_index(
        "uq_sso_identities_user",
        "sso_identities",
        ["organization_id", "user_id"],
        unique=True,
        postgresql_where=sa.text("removed_at IS NULL"),
    )
    op.create_table(
        "sso_active_domains",
        sa.Column("domain", sa.String(length=253), nullable=False),
        sa.Column("connection_id", sa.Uuid(), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["connection_id"],
            ["sso_connections.id"],
            name=op.f("fk_sso_active_domains_connection_id_sso_connections"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_sso_active_domains_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("domain", name=op.f("pk_sso_active_domains")),
    )
    op.create_index(
        op.f("ix_sso_active_domains_connection_id"),
        "sso_active_domains",
        ["connection_id"],
        unique=False,
    )
    op.create_table(
        "sso_attempts",
        sa.Column(
            "kind",
            sa.Enum("login", "test", name="sso_attempt_kind", native_enum=False, length=32),
            nullable=False,
        ),
        sa.Column("connection_id", sa.Uuid(), nullable=False),
        sa.Column("connection_version", sa.Integer(), nullable=False),
        sa.Column("state_hash", sa.String(length=64), nullable=False),
        sa.Column("browser_hash", sa.String(length=64), nullable=False),
        sa.Column("nonce_hash", sa.String(length=64), nullable=False),
        sa.Column("verifier_encrypted", sa.String(length=500), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("link_hash", sa.String(length=64), nullable=True),
        sa.Column("link_user_id", sa.Uuid(), nullable=True),
        sa.Column("link_subject", sa.String(length=255), nullable=True),
        sa.Column("link_email", sa.String(length=320), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["connection_id"],
            ["sso_connections.id"],
            name=op.f("fk_sso_attempts_connection_id_sso_connections"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["link_user_id"],
            ["users.id"],
            name=op.f("fk_sso_attempts_link_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_sso_attempts_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sso_attempts")),
        sa.UniqueConstraint("link_hash", name=op.f("uq_sso_attempts_link_hash")),
        sa.UniqueConstraint("state_hash", name=op.f("uq_sso_attempts_state_hash")),
    )
    op.create_index(
        op.f("ix_sso_attempts_connection_id"), "sso_attempts", ["connection_id"], unique=False
    )
    op.create_index("ix_sso_attempts_expires_at", "sso_attempts", ["expires_at"], unique=False)
    op.add_column("notifications", sa.Column("organization_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        op.f("fk_notifications_organization_id_organizations"),
        "notifications",
        "organizations",
        ["organization_id"],
        ["id"],
        ondelete="CASCADE",
    )
    # Notifications without an audit, from their links (Sprints 10 and 12).
    op.execute("""
        UPDATE notifications n SET organization_id = o.id FROM organizations o
        WHERE n.audit_id IS NULL AND n.link LIKE '/app/retention%?org=%'
          AND o.id::text = split_part(n.link, '?org=', 2)
    """)
    op.execute("""
        UPDATE notifications n SET organization_id = d.organization_id FROM library_documents d
        WHERE n.audit_id IS NULL AND n.link = '/app/documents/' || d.id::text
    """)
    op.add_column(
        "organizations",
        sa.Column("sso_required", sa.Boolean(), server_default="false", nullable=False),
    )
    op.add_column(
        "user_sessions",
        sa.Column(
            "auth_method",
            sa.Enum("password", "sso", name="auth_method", native_enum=False, length=16),
            server_default="password",
            nullable=False,
        ),
    )
    op.add_column("user_sessions", sa.Column("sso_organization_id", sa.Uuid(), nullable=True))
    op.create_check_constraint(
        op.f("ck_user_sessions_sso_organization"),
        "user_sessions",
        "(auth_method = 'sso') = (sso_organization_id IS NOT NULL)",
    )
    op.create_index(
        "ix_user_sessions_sso_organization",
        "user_sessions",
        ["sso_organization_id"],
        unique=False,
        postgresql_where=sa.text("sso_organization_id IS NOT NULL"),
    )
    op.create_foreign_key(
        op.f("fk_user_sessions_sso_organization_id_organizations"),
        "user_sessions",
        "organizations",
        ["sso_organization_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.drop_index(
        op.f("uq_users_idp_identity"),
        table_name="users",
        postgresql_where="(idp_subject IS NOT NULL)",
    )
    op.drop_column("users", "idp_issuer")
    op.drop_column("users", "idp_subject")
    # ### end Alembic commands ###
    op.execute(GUARD)
    op.execute(DOMAIN_GUARD)
    for table in GUARDED:
        when = "INSERT OR UPDATE OR DELETE" if table == "sso_connections" else "UPDATE OR DELETE"
        op.execute(f"""
            CREATE TRIGGER {table}_guard
            BEFORE {when} ON {table}
            FOR EACH ROW EXECUTE FUNCTION sso_guard();
        """)
        op.execute(f"""
            CREATE TRIGGER {table}_no_truncate
            BEFORE TRUNCATE ON {table}
            FOR EACH STATEMENT EXECUTE FUNCTION sso_guard();
        """)
    op.execute("""
        CREATE TRIGGER sso_active_domains_guard
        BEFORE INSERT OR UPDATE ON sso_active_domains
        FOR EACH ROW EXECUTE FUNCTION sso_domain_guard();
    """)
    op.execute("""
        CREATE TRIGGER sso_events_no_update_delete
        BEFORE UPDATE OR DELETE ON sso_events
        FOR EACH ROW EXECUTE FUNCTION vuln_append_only_guard('actor_user_id');
    """)
    op.execute("""
        CREATE TRIGGER sso_events_no_truncate
        BEFORE TRUNCATE ON sso_events
        FOR EACH STATEMENT EXECUTE FUNCTION vuln_append_only_guard('actor_user_id');
    """)


def downgrade() -> None:
    """Downgrade schema."""
    # Without the columns below an SSO session would open every organisation.
    op.execute(
        "UPDATE user_sessions SET revoked_at = now() "
        "WHERE auth_method = 'sso' AND revoked_at IS NULL"
    )
    # ### commands auto generated by Alembic - please adjust! ###
    op.add_column("users", sa.Column("idp_subject", sa.VARCHAR(length=255), nullable=True))
    op.add_column("users", sa.Column("idp_issuer", sa.VARCHAR(length=500), nullable=True))
    op.create_index(
        op.f("uq_users_idp_identity"),
        "users",
        ["idp_issuer", "idp_subject"],
        unique=True,
        postgresql_where="(idp_subject IS NOT NULL)",
    )
    op.drop_index(
        "ix_user_sessions_sso_organization",
        table_name="user_sessions",
        postgresql_where=sa.text("sso_organization_id IS NOT NULL"),
    )
    op.drop_constraint(op.f("ck_user_sessions_sso_organization"), "user_sessions", type_="check")
    op.drop_constraint(
        op.f("fk_user_sessions_sso_organization_id_organizations"),
        "user_sessions",
        type_="foreignkey",
    )
    op.drop_column("user_sessions", "sso_organization_id")
    op.drop_column("user_sessions", "auth_method")
    op.drop_column("organizations", "sso_required")
    op.drop_constraint(
        op.f("fk_notifications_organization_id_organizations"), "notifications", type_="foreignkey"
    )
    op.drop_column("notifications", "organization_id")
    op.drop_index("ix_sso_attempts_expires_at", table_name="sso_attempts")
    op.drop_index(op.f("ix_sso_attempts_connection_id"), table_name="sso_attempts")
    op.drop_table("sso_attempts")
    op.drop_index(op.f("ix_sso_active_domains_connection_id"), table_name="sso_active_domains")
    op.drop_table("sso_active_domains")
    op.drop_index(
        "uq_sso_identities_user",
        table_name="sso_identities",
        postgresql_where=sa.text("removed_at IS NULL"),
    )
    op.drop_index(
        "uq_sso_identities_subject",
        table_name="sso_identities",
        postgresql_where=sa.text("removed_at IS NULL"),
    )
    op.drop_index("ix_sso_identities_user_id", table_name="sso_identities")
    op.drop_table("sso_identities")
    op.drop_index("ix_sso_events_subject", table_name="sso_events")
    op.drop_index("ix_sso_events_org", table_name="sso_events")
    op.drop_table("sso_events")
    op.drop_index(
        "uq_sso_connections_draft",
        table_name="sso_connections",
        postgresql_where=sa.text("status = 'DRAFT'"),
    )
    op.drop_index(
        "uq_sso_connections_active",
        table_name="sso_connections",
        postgresql_where=sa.text("status = 'ACTIVE'"),
    )
    op.drop_table("sso_connections")
    # ### end Alembic commands ###
    op.execute("DROP FUNCTION IF EXISTS sso_guard()")
    op.execute("DROP FUNCTION IF EXISTS sso_domain_guard()")
