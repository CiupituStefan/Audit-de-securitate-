"""Sprint 20: who an event of the log is about, next to who recorded it.

New tables: ``audit_event_organizations`` (append-only: the organisations, other than the
one an event was recorded for, that it is about) and ``security_log_state`` (one row that
only this migration writes: from which event on the first table is kept). One new column,
``audit_events.by_platform_admin``, empty for every existing event.

No existing event is changed, and the triggers that protect ``audit_events`` stay as they
are. The indexes are built while the table cannot be written to: a moment for a small log,
some seconds for millions of events.

The downgrade drops all this. A later upgrade then starts again from its own day.

Revision ID: 0025
Revises: 0024
Create Date: 2026-12-30 18:20:11.402713

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0025"
down_revision: str | Sequence[str] | None = "0024"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOTIFICATIONS = "'admin_added', 'member_mfa_reset', 'member_account_locked', 'many_downloads'"


def upgrade() -> None:
    """Upgrade schema."""
    # First: it waits for whoever is writing an event, so the number kept below is the
    # last one of before.
    op.add_column("audit_events", sa.Column("by_platform_admin", sa.Boolean(), nullable=True))
    op.create_index("ix_audit_events_org_id", "audit_events", ["organization_id", "id"])
    op.create_index("ix_audit_events_actor_time", "audit_events", ["actor_user_id", "occurred_at"])
    op.create_table(
        "audit_event_organizations",
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("event_id", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint(
            "organization_id", "event_id", name=op.f("pk_audit_event_organizations")
        ),
    )
    for name, events, each in (
        ("no_update_delete", "UPDATE OR DELETE", "ROW"),
        ("no_truncate", "TRUNCATE", "STATEMENT"),
    ):
        op.execute(
            f"CREATE TRIGGER audit_event_organizations_{name} "
            f"BEFORE {events} ON audit_event_organizations "
            f"FOR EACH {each} EXECUTE FUNCTION vuln_append_only_guard('event_id')"
        )
    op.create_table(
        "security_log_state",
        sa.Column("id", sa.SmallInteger(), autoincrement=False, nullable=False),
        sa.Column("since", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_event_id", sa.BigInteger(), nullable=False),
        sa.CheckConstraint("id = 1", name=op.f("ck_security_log_state_one_row")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_security_log_state")),
    )
    op.execute(
        "INSERT INTO security_log_state (id, since, last_event_id) "
        "SELECT 1, now(), coalesce(max(id), 0) FROM audit_events"
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.execute(f"DELETE FROM notifications WHERE kind IN ({NOTIFICATIONS})")
    op.execute(f"DELETE FROM notification_preferences WHERE kind IN ({NOTIFICATIONS})")
    op.drop_table("security_log_state")
    op.drop_table("audit_event_organizations")
    op.drop_index("ix_audit_events_actor_time", table_name="audit_events")
    op.drop_index("ix_audit_events_org_id", table_name="audit_events")
    op.drop_column("audit_events", "by_platform_admin")
