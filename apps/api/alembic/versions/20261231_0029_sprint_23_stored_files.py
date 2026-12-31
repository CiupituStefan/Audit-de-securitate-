"""Sprint 23: the stored files as a whole.

New tables: ``stored_file_checks`` (what the regular check last found for each file) and
``storage_keys`` (the names of the keys that files were stored with, so that the application
does not start without one that is still needed). They start empty: the checks and the start
of the application fill them. No existing row is changed.

The downgrade drops both, and the notifications about stored files. The files themselves stay
as they are, encrypted with whatever key each has then: the version before opens them all with
the same settings.

Revision ID: 0029
Revises: 0028
Create Date: 2026-12-31 09:12:40.227318

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0029"
down_revision: str | Sequence[str] | None = "0028"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _when(name: str, *, now: bool = False, nullable: bool = True) -> sa.Column[object]:
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        server_default=sa.text("now()") if now else None,
        nullable=nullable,
    )


def upgrade() -> None:
    """Upgrade schema."""
    checks = "stored_file_checks"
    op.create_table(
        checks,
        sa.Column("storage_key", sa.String(length=500), nullable=False),
        sa.Column("source", sa.String(length=40), nullable=False),
        sa.Column("row_id", sa.Uuid(), nullable=False),
        sa.Column("key_name", sa.String(length=32), nullable=True),
        _when("checked_at", nullable=False),
        sa.Column("result", sa.String(length=10), nullable=False),
        _when("problem_since"),
        sa.CheckConstraint(
            "result IN ('ok', 'missing', 'damaged', 'no_key', 'refused')",
            name=op.f(f"ck_{checks}_result_known"),
        ),
        sa.CheckConstraint(
            "(result = 'ok') = (problem_since IS NULL)", name=op.f(f"ck_{checks}_problem_dated")
        ),
        sa.PrimaryKeyConstraint("storage_key", name=op.f(f"pk_{checks}")),
    )
    op.create_index(f"ix_{checks}_checked_at", checks, ["checked_at"])
    op.create_table(
        "storage_keys",
        sa.Column("name", sa.String(length=32), nullable=False),
        sa.Column("sample", sa.LargeBinary(), nullable=False),
        _when("first_seen_at", now=True, nullable=False),
        _when("retired_at"),
        sa.PrimaryKeyConstraint("name", name=op.f("pk_storage_keys")),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.execute("DELETE FROM notifications WHERE kind = 'stored_files_problem'")
    op.execute("DELETE FROM notification_preferences WHERE kind = 'stored_files_problem'")
    op.drop_table("storage_keys")
    op.drop_table("stored_file_checks")
