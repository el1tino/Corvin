from __future__ import annotations

from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from app.config import get_settings
from app.database import Base

# Importing the models registers every table on Base's metadata for autogenerate.
from app.models import (  # noqa: F401
    AuditEvent,
    ClassificationRun,
    CustomerConfig,
    Draft,
    Incident,
    User,
)

config = context.config

if config.config_file_name is not None:
    # Keep the app's own loggers working when migrations run in-process.
    fileConfig(config.config_file_name, disable_existing_loggers=False)

# The tables' owner when it has its own login (brief item M4), else the app's
# role. A percent sign, as in a URL-encoded password, is doubled for configparser.
_settings = get_settings()
_url = _settings.migration_database_url or _settings.database_url
config.set_main_option("sqlalchemy.url", _url.replace("%", "%%"))

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url, target_metadata=target_metadata, literal_binds=True, dialect_opts={"paramstyle": "named"}
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        hide_parameters=True,  # a migration can copy incident content; see app/database.py
    )
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
