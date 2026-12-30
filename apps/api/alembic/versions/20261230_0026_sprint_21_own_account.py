"""Sprint 21: a person's own account when it changes.

New tables: ``email_changes`` (requests to change the address, deleted after a term) and
``platform_admin_grants`` (who has, had or is proposed for the right of platform
administrator). Whoever has the right today gets a row that says so.

Names at the time of an event are read from the log itself and need no column.

The downgrade drops both tables; addresses and rights stay as they are then.

Revision ID: 0026
Revises: 0025
Create Date: 2026-12-30 22:40:07.118254

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0026"
down_revision: str | Sequence[str] | None = "0025"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOTIFICATIONS = (
    "'member_name_changed', 'member_email_changed', 'recovery_codes_low', "
    "'platform_admin_proposed', 'platform_admin_offered', 'platform_admin_changed'"
)


def _when(name: str, *, now: bool = False, nullable: bool = True) -> sa.Column[object]:
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        server_default=sa.text("now()") if now else None,
        nullable=nullable,
    )


def _user(table: str, name: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        [name], ["users.id"], name=op.f(f"fk_{table}_{name}_users"), ondelete="RESTRICT"
    )


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "email_changes",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("old_email", sa.String(length=320), nullable=False),
        sa.Column("new_email", sa.String(length=320), nullable=False),
        sa.Column("confirm_hash", sa.String(length=64), nullable=False),
        sa.Column("stop_hash", sa.String(length=64), nullable=False),
        _when("requested_at", now=True, nullable=False),
        _when("expires_at", nullable=False),
        _when("closed_at"),
        sa.Column("outcome", sa.String(length=16), nullable=True),
        sa.CheckConstraint(
            "outcome IN ('done','stopped','withdrawn','replaced','taken','expired')",
            name=op.f("ck_email_changes_outcome_known"),
        ),
        sa.CheckConstraint(
            "(closed_at IS NULL) = (outcome IS NULL)",
            name=op.f("ck_email_changes_closed_complete"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_email_changes_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_email_changes")),
        sa.UniqueConstraint("confirm_hash", name=op.f("uq_email_changes_confirm_hash")),
        sa.UniqueConstraint("stop_hash", name=op.f("uq_email_changes_stop_hash")),
    )
    op.create_index(op.f("ix_email_changes_user_id"), "email_changes", ["user_id"])
    op.create_index(
        "uq_email_changes_open",
        "email_changes",
        ["user_id"],
        unique=True,
        postgresql_where=sa.text("outcome IS NULL"),
    )

    grants = "platform_admin_grants"
    op.create_table(
        grants,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=True),
        sa.Column("email", sa.String(length=320), nullable=True),
        sa.Column("full_name", sa.String(length=200), nullable=True),
        sa.Column("locale", sa.String(length=5), nullable=False),
        sa.Column("via", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("proposed_by_user_id", sa.Uuid(), nullable=True),
        _when("proposed_at", now=True, nullable=False),
        sa.Column("decided_by_user_id", sa.Uuid(), nullable=True),
        _when("decided_at"),
        _when("expires_at"),
        _when("accepted_at"),
        _when("closed_at"),
        sa.Column("outcome", sa.String(length=16), nullable=True),
        sa.Column("closed_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("end_reason", sa.Text(), nullable=True),
        sa.CheckConstraint(
            "via IN ('application','command_line','earlier')",
            name=op.f("ck_platform_admin_grants_via_known"),
        ),
        sa.CheckConstraint(
            "outcome IN ('refused','withdrawn','declined','expired','ended')",
            name=op.f("ck_platform_admin_grants_outcome_known"),
        ),
        sa.CheckConstraint(
            "(closed_at IS NULL) = (outcome IS NULL)",
            name=op.f("ck_platform_admin_grants_closed_complete"),
        ),
        sa.CheckConstraint(
            "(decided_by_user_id IS NULL) = (decided_at IS NULL)",
            name=op.f("ck_platform_admin_grants_decided"),
        ),
        sa.CheckConstraint(
            "decided_by_user_id <> proposed_by_user_id",
            name=op.f("ck_platform_admin_grants_two_people"),
        ),
        sa.CheckConstraint(
            "via <> 'application' OR accepted_at IS NULL OR "
            "(proposed_by_user_id IS NOT NULL AND decided_by_user_id IS NOT NULL)",
            name=op.f("ck_platform_admin_grants_accepted_after_two"),
        ),
        sa.CheckConstraint(
            "user_id IS NOT NULL OR (accepted_at IS NULL AND (email IS NOT NULL OR "
            "outcome IS NOT NULL))",
            name=op.f("ck_platform_admin_grants_somebody"),
        ),
        *[
            _user(grants, c)
            for c in ("user_id", "proposed_by_user_id", "decided_by_user_id", "closed_by_user_id")
        ],
        sa.PrimaryKeyConstraint("id", name=op.f("pk_platform_admin_grants")),
    )
    op.create_index(op.f("ix_platform_admin_grants_user_id"), grants, ["user_id"])
    op.create_index(
        "uq_platform_admin_grants_open",
        grants,
        ["user_id"],
        unique=True,
        postgresql_where=sa.text("outcome IS NULL AND user_id IS NOT NULL"),
    )
    op.create_index(
        "uq_platform_admin_grants_open_email",
        grants,
        ["email"],
        unique=True,
        postgresql_where=sa.text("outcome IS NULL AND email IS NOT NULL"),
    )
    op.execute(
        f"INSERT INTO {grants} (id, user_id, locale, via, proposed_at, accepted_at) "
        "SELECT gen_random_uuid(), id, locale, 'earlier', created_at, created_at "
        "FROM users WHERE is_platform_admin"
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.execute(f"DELETE FROM notifications WHERE kind IN ({NOTIFICATIONS})")
    op.execute(f"DELETE FROM notification_preferences WHERE kind IN ({NOTIFICATIONS})")
    op.drop_table("platform_admin_grants")
    op.drop_table("email_changes")
