"""Single sign-on with OpenID Connect, per organisation (Sprint 13).

* ``sso_connections``: every version of an organisation's connection. One draft and one
  active version at most; the approver is never the author and a version is approved only
  after a successful test sign-in. The client secret is encrypted and erased when the
  version closes.
* ``sso_active_domains``: which active connection an e-mail domain belongs to (one).
* ``sso_identities``: the person behind issuer + ``sub`` in one organisation. Removed,
  never deleted.
* ``sso_attempts``: sign-ins in progress, used once, short-lived, purged daily.
* ``sso_events``: append-only history.

The trigger ``sso_guard`` refuses DELETE on connections and identities and freezes what
was approved.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.sso import AttemptKind, ConnectionStatus, LinkMethod, SsoError
from app.db.base import Base, UUIDPrimaryKey, utcnow
from app.models.operations import _History
from app.models.organization import _enum


def _user_fk() -> Mapped[uuid.UUID | None]:
    return mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


def _org_fk() -> Mapped[uuid.UUID]:
    return mapped_column(ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False)


def _created_at() -> Mapped[datetime]:
    return mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=text("now()"), nullable=False
    )


def _when() -> Mapped[datetime | None]:
    return mapped_column(DateTime(timezone=True))


class SsoConnection(UUIDPrimaryKey, Base):
    __tablename__ = "sso_connections"
    __table_args__ = (
        UniqueConstraint("organization_id", "number", name="uq_sso_connections_number"),
        CheckConstraint(
            "approved_by_user_id IS NULL OR approved_by_user_id IS DISTINCT FROM author_user_id",
            name="four_eyes",
        ),
        CheckConstraint(
            "(approved_at IS NOT NULL) = (status IN ('ACTIVE', 'REPLACED', 'DISABLED'))",
            name="approved_when_used",
        ),
        CheckConstraint("approved_at IS NULL OR tested_at IS NOT NULL", name="tested_first"),
        CheckConstraint(
            "(closed_at IS NOT NULL) = (status IN ('REPLACED', 'DISABLED', 'DISCARDED'))",
            name="closed_when_final",
        ),
        CheckConstraint(
            "(client_secret_encrypted IS NOT NULL) = (status IN ('DRAFT', 'ACTIVE'))",
            name="secret_erased",
        ),
        Index(
            "uq_sso_connections_draft",
            "organization_id",
            unique=True,
            postgresql_where=text("status = 'DRAFT'"),
        ),
        Index(
            "uq_sso_connections_active",
            "organization_id",
            unique=True,
            postgresql_where=text("status = 'ACTIVE'"),
        ),
    )

    organization_id: Mapped[uuid.UUID] = _org_fk()
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[ConnectionStatus] = mapped_column(
        _enum(ConnectionStatus, "sso_connection_status"), nullable=False
    )
    display_name: Mapped[str] = mapped_column(String(100), nullable=False)
    issuer: Mapped[str] = mapped_column(String(500), nullable=False)
    client_id: Mapped[str] = mapped_column(String(300), nullable=False)
    client_secret_encrypted: Mapped[str | None] = mapped_column(String(4000))
    secret_expires_on: Mapped[date | None] = mapped_column(Date)
    domains: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    # Members other than administrators then reach the organisation only through SSO.
    sso_required: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False
    )
    # The last person who wrote the settings: whoever edits a draft becomes its author.
    author_user_id: Mapped[uuid.UUID | None] = _user_fk()
    created_at: Mapped[datetime] = _created_at()
    # Any edit clears the test.
    tested_at: Mapped[datetime | None] = _when()
    tested_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    last_test_error: Mapped[SsoError | None] = mapped_column(_enum(SsoError, "sso_error"))
    approved_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    approved_at: Mapped[datetime | None] = _when()
    closed_by_user_id: Mapped[uuid.UUID | None] = _user_fk()
    closed_at: Mapped[datetime | None] = _when()
    version: Mapped[int] = mapped_column(Integer, default=1, server_default="1", nullable=False)


class SsoActiveDomain(Base):
    __tablename__ = "sso_active_domains"

    domain: Mapped[str] = mapped_column(String(253), primary_key=True)
    connection_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sso_connections.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    organization_id: Mapped[uuid.UUID] = _org_fk()


class SsoIdentity(UUIDPrimaryKey, Base):
    __tablename__ = "sso_identities"
    __table_args__ = (
        Index(
            "uq_sso_identities_subject",
            "organization_id",
            "issuer",
            "subject",
            unique=True,
            postgresql_where=text("removed_at IS NULL"),
        ),
        Index(
            "uq_sso_identities_user",
            "organization_id",
            "user_id",
            unique=True,
            postgresql_where=text("removed_at IS NULL"),
        ),
        Index("ix_sso_identities_user_id", "user_id"),
    )

    organization_id: Mapped[uuid.UUID] = _org_fk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    issuer: Mapped[str] = mapped_column(String(500), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    # The address at linking time, for the administrators; never used to sign in.
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    method: Mapped[LinkMethod] = mapped_column(_enum(LinkMethod, "sso_link_method"), nullable=False)
    linked_at: Mapped[datetime] = _created_at()
    last_login_at: Mapped[datetime | None] = _when()
    removed_at: Mapped[datetime | None] = _when()
    removed_by_user_id: Mapped[uuid.UUID | None] = _user_fk()


class SsoAttempt(UUIDPrimaryKey, Base):
    """One sign-in in progress. Only hashes of the state, the nonce and the browser's
    cookie are stored; the PKCE verifier is encrypted."""

    __tablename__ = "sso_attempts"
    __table_args__ = (Index("ix_sso_attempts_expires_at", "expires_at"),)

    kind: Mapped[AttemptKind] = mapped_column(
        _enum(AttemptKind, "sso_attempt_kind"), nullable=False
    )
    connection_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sso_connections.id", ondelete="CASCADE"), index=True, nullable=False
    )
    connection_version: Mapped[int] = mapped_column(Integer, nullable=False)
    state_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    browser_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    nonce_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    verifier_encrypted: Mapped[str] = mapped_column(String(500), nullable=False)
    # The administrator who runs a test.
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = _created_at()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = _when()
    # An existing account that signed in for the first time: waits for its owner to
    # confirm with the password and the authenticator.
    link_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    link_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    link_subject: Mapped[str | None] = mapped_column(String(255))
    link_email: Mapped[str | None] = mapped_column(String(320))


class SsoEvent(_History, Base):
    __tablename__ = "sso_events"
    __table_args__ = (
        Index("ix_sso_events_org", "organization_id", "created_at"),
        Index("ix_sso_events_subject", "subject_id"),
    )

    organization_id: Mapped[uuid.UUID] = _org_fk()
    # Connection or identity (no FK: the history does not depend on the row).
    subject_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
