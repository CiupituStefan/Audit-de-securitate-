"""Sprint 22: passkeys and security keys.

New tables: ``user_keys`` (the public half of each key) and ``user_key_challenges`` (what a
key was asked to sign, deleted when it is answered or after its minutes).
``users.codes_off_at``: the codes of the authenticator app are not accepted.

The downgrade removes the keys and the choice: codes work again for everybody. Everybody
still has the authenticator app and the recovery codes, which it leaves alone.

Revision ID: 0028
Revises: 0027
Create Date: 2026-12-31 02:04:51.906417

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0028"
down_revision: str | Sequence[str] | None = "0027"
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
    op.add_column("users", _when("codes_off_at"))
    op.create_table(
        "user_keys",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("credential_id", sa.LargeBinary(), nullable=False),
        sa.Column("public_key", sa.LargeBinary(), nullable=False),
        sa.Column("sign_count", sa.BigInteger(), nullable=False),
        sa.Column("name", sa.String(length=80), nullable=False),
        sa.Column("alone", sa.Boolean(), nullable=False),
        sa.Column("synced", sa.Boolean(), nullable=False),
        sa.Column("transports", sa.String(length=120), nullable=True),
        _when("created_at", now=True, nullable=False),
        _when("last_used_at"),
        sa.CheckConstraint(
            "length(credential_id) BETWEEN 1 AND 1023",
            name=op.f("ck_user_keys_credential_id_length"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_user_keys_user_id_users"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_user_keys")),
        sa.UniqueConstraint("credential_id", name=op.f("uq_user_keys_credential_id")),
    )
    op.create_index(op.f("ix_user_keys_user_id"), "user_keys", ["user_id"])
    challenges = "user_key_challenges"
    op.create_table(
        challenges,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("challenge_hash", sa.String(length=64), nullable=False),
        sa.Column("purpose", sa.String(length=16), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=True),
        sa.Column("session_id", sa.Uuid(), nullable=True),
        _when("expires_at", nullable=False),
        sa.CheckConstraint(
            "purpose IN ('add','second','confirm','alone')",
            name=op.f(f"ck_{challenges}_purpose_known"),
        ),
        sa.CheckConstraint(
            "(purpose = 'alone') = (user_id IS NULL) AND (user_id IS NULL) = (session_id IS NULL)",
            name=op.f(f"ck_{challenges}_whose"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f(f"fk_{challenges}_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["session_id"],
            ["user_sessions.id"],
            name=op.f(f"fk_{challenges}_session_id_user_sessions"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{challenges}")),
        sa.UniqueConstraint("challenge_hash", name=op.f(f"uq_{challenges}_challenge_hash")),
    )
    for column in ("user_id", "session_id", "expires_at"):
        op.create_index(op.f(f"ix_{challenges}_{column}"), challenges, [column])


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_table("user_key_challenges")
    op.drop_table("user_keys")
    op.drop_column("users", "codes_off_at")
