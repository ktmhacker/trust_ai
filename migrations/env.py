"""Alembic environment.

The database URL is read from the application settings (DATABASE_URL), never
from alembic.ini, so credentials stay in the environment.
"""

from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from app.config import settings
from app.models import Base

config = context.config

# fileConfig() resets the root logger's handlers. That is correct for the
# `alembic` CLI, which owns the process, but destructive when the application
# calls migrations at startup: it would tear down the JSON logging configured in
# app.observability and silently drop every subsequent log line to plain text.
# app.db.run_migrations sets this attribute to False to opt out.
if config.attributes.get("configure_logger", True) and config.config_file_name:
    fileConfig(config.config_file_name)

# Fall back to DATABASE_URL, but never override a URL the caller already set.
# Overriding it would make migrations untargetable — you could not point them at
# a staging database, a test database, or anything but the process default.
if not config.get_main_option("sqlalchemy.url", None):
    config.set_main_option("sqlalchemy.url", settings.sqlalchemy_url)

target_metadata = Base.metadata


def _include_object(obj, name, type_, reflected, compare_to):
    # Nothing to exclude today; the hook exists so future non-managed tables
    # can be skipped without restructuring.
    return True


def run_migrations_offline() -> None:
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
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

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            include_object=_include_object,
            # SQLite cannot ALTER most things in place; batch mode rewrites the
            # table instead, so the same migration runs on SQLite and Postgres.
            render_as_batch=connection.dialect.name == "sqlite",
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
