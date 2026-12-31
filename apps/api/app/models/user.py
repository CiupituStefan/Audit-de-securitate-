from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.sso import AuthMethod
from app.db.base import Base, Timestamps, UUIDPrimaryKey, utcnow

if TYPE_CHECKING:
    from app.models.organization import Membership


class User(UUIDPrimaryKey, Timestamps, Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("email = lower(email)", name="email_lowercase"),
        CheckConstraint("locale IN ('ro', 'en')", name="locale_supported"),
        CheckConstraint(
            "removed_at IS NULL OR (NOT is_active AND NOT is_platform_admin AND "
            "NOT mfa_enabled AND password_hash IS NULL AND mfa_secret_encrypted IS NULL AND "
            "mfa_pending_secret_encrypted IS NULL)",
            name="removed_closed",
        ),
    )

    # Stored lower-cased; uniqueness enforced by a unique index.
    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(200), nullable=False)
    password_hash: Mapped[str | None] = mapped_column(String(255))
    locale: Mapped[str] = mapped_column(String(5), default="ro", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_platform_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # MFA (TOTP). Secrets are encrypted at rest with app.core.crypto.
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_secret_encrypted: Mapped[str | None] = mapped_column(Text)
    mfa_pending_secret_encrypted: Mapped[str | None] = mapped_column(Text)
    mfa_last_used_step: Mapped[int | None] = mapped_column(Integer)

    # Sprint 22: only with a key (or a recovery code); needs two keys.
    codes_off_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    failed_login_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Sprint 19: the person was removed. The row stays, because histories point to it, with
    # "Former user <code>" for a name; it can never be used again.
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    memberships: Mapped[list[Membership]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        foreign_keys="Membership.user_id",
    )


class UserSession(UUIDPrimaryKey, Base):
    """Server-side session. Only the SHA-256 of the cookie token is stored."""

    __tablename__ = "user_sessions"
    __table_args__ = (
        CheckConstraint(
            "mfa_method IN ('totp','recovery_code','key','passkey')", name="mfa_method_known"
        ),
        CheckConstraint(
            "(auth_method = 'sso') = (sso_organization_id IS NOT NULL)", name="sso_organization"
        ),
        Index(
            "ix_user_sessions_sso_organization",
            "sso_organization_id",
            postgresql_where=text("sso_organization_id IS NOT NULL"),
        ),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    csrf_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    mfa_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Sprint 22: ``app.core.accounts.MfaMethod``; empty for sessions older than that.
    mfa_method: Mapped[str | None] = mapped_column(String(16))
    # Passwords and codes refused inside the session since the last right one.
    wrong_answers: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), default=utcnow, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ip_address: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(500))
    # Sprint 13: how the first factor was proven. An SSO session opens only this
    # organisation (app.api.deps.Auth.memberships).
    auth_method: Mapped[AuthMethod] = mapped_column(
        Enum(
            AuthMethod,
            name="auth_method",
            values_callable=lambda e: [m.value for m in e],
            native_enum=False,
            length=16,
            validate_strings=True,
        ),
        default=AuthMethod.PASSWORD,
        server_default="password",
        nullable=False,
    )
    sso_organization_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE")
    )

    user: Mapped[User] = relationship()


class MfaRecoveryCode(UUIDPrimaryKey, Base):
    __tablename__ = "mfa_recovery_codes"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), default=utcnow, nullable=False
    )


class UserToken(UUIDPrimaryKey, Base):
    """Single-use account token (password reset, invitation). Only a SHA-256 is stored."""

    __tablename__ = "user_tokens"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    purpose: Mapped[str] = mapped_column(String(32), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE")
    )
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), default=utcnow, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
