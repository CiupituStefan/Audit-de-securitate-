from __future__ import annotations

from logging.config import fileConfig

from sqlalchemy import engine_from_config, pool

import app.models  # noqa: F401  (registers tables)
from alembic import context
from app.core.config import get_settings
from app.db.base import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# An explicit URL (config.attributes["database_url"], used by tests that migrate a
# second database) wins over the settings.
_url = config.attributes.get("database_url") or get_settings().database_url
config.set_main_option("sqlalchemy.url", _url.replace("%", "%%"))
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    owner = get_settings().db_owner_role
    with connectable.connect() as connection:
        if owner:
            # Sprint 06.1 (R27): the migrator is a member of the owner role without
            # inheriting it; every object a migration creates belongs to the owner.
            from sqlalchemy import text

            from app.db.roles import ident

            connection.execute(text(f"SET ROLE {ident(owner)}"))
            connection.commit()
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
