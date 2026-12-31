"""Sprint 22: how a session was opened, and wrong answers given inside it.

``user_sessions.mfa_method``: what proved the person besides the password. Sessions of
before the migration do not say it. ``user_sessions.wrong_answers``: passwords and codes
refused inside the session since the last right one; five end it (R133).

Revision ID: 0027
Revises: 0026
Create Date: 2026-12-31 01:10:22.481035

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0027"
down_revision: str | Sequence[str] | None = "0026"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

METHOD = "ck_user_sessions_mfa_method_known"


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column("user_sessions", sa.Column("mfa_method", sa.String(length=16), nullable=True))
    op.add_column(
        "user_sessions",
        sa.Column("wrong_answers", sa.Integer(), server_default="0", nullable=False),
    )
    op.create_check_constraint(
        op.f(METHOD),
        "user_sessions",
        "mfa_method IN ('totp','recovery_code','key','passkey')",
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_constraint(op.f(METHOD), "user_sessions", type_="check")
    op.drop_column("user_sessions", "wrong_answers")
    op.drop_column("user_sessions", "mfa_method")
