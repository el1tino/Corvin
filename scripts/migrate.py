"""Bring the database schema up to date, and set up the app's own role.

    python -m scripts.migrate

With MIGRATION_DATABASE_URL set (brief item M4), the migrations run as that
role, which owns the tables. The role in DATABASE_URL, the one the app signs
in as, is created if it is missing, gets only the privileges the app needs
(app/db_roles.py), and is checked by signing in as it. Give
MIGRATION_DATABASE_URL to this command and never to the running app.

Without it, the migrations run as the role in DATABASE_URL: a single role,
for development and SQLite. When that role may not change the schema (the
web and worker containers), this only checks that nothing is left to run.

It waits up to a minute for the database, and may be run again at any time.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import URL, create_engine, make_url
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.pool import NullPool

from app.config import PUBLISHED_PLACEHOLDERS, Settings, get_settings
from app.db_roles import (
    create_role_if_missing,
    grant_app_privileges,
    may_change_schema,
    powers_over_audit_trail,
)

ROOT = Path(__file__).resolve().parent.parent


class MigrationRefused(RuntimeError):
    """The roles are not set up so that this can go ahead; the message says why."""


def alembic_config() -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    return config


def wait_for_database(url: URL, attempts: int = 30, pause: float = 2) -> None:
    engine = create_engine(url, poolclass=NullPool)
    for attempt in range(1, attempts + 1):
        try:
            with engine.connect():
                return
        except OperationalError as exc:
            if attempt == attempts:
                raise MigrationRefused(f"The database never became ready: {exc.orig}") from exc
            print(f"Database not ready yet ({exc.orig}); retrying...")
            time.sleep(pause)


def migrate_as_owner(settings: Settings) -> None:
    owner, app = make_url(settings.migration_database_url), make_url(settings.database_url)
    if any(url.get_backend_name() != "postgresql" for url in (owner, app)):
        raise MigrationRefused("MIGRATION_DATABASE_URL is for Postgres only: SQLite has no roles")
    if not app.username or owner.username == app.username:
        raise MigrationRefused(
            "MIGRATION_DATABASE_URL and DATABASE_URL must name two roles: the first owns the tables, "
            "and the second, which the app signs in as, must not"
        )
    if settings.is_production and owner.password in PUBLISHED_PLACEHOLDERS["MIGRATION_DATABASE_URL"]:
        raise MigrationRefused(
            "Refusing to run in production: the password in MIGRATION_DATABASE_URL is published in this "
            "repository, so anyone who reaches the database could sign in as the tables' owner"
        )

    wait_for_database(owner)
    command.upgrade(alembic_config(), "head")
    engine = create_engine(owner, poolclass=NullPool)
    try:
        with engine.begin() as conn:
            created = create_role_if_missing(conn, app.username, app.password)
            grant_app_privileges(conn, app.username)
    except SQLAlchemyError as exc:
        raise MigrationRefused(
            f"The schema is up to date, but {owner.username} could not set up the app's role "
            f"{app.username}: {getattr(exc, 'orig', exc)}. docs/database-roles.md has the SQL to run by hand"
        ) from exc
    if created:
        print(f"Created the app's database role {app.username}.")

    # Sign in as the app will, so a wrong password or a role with too much
    # power stops the deployment here.
    try:
        with create_engine(app, poolclass=NullPool).connect() as conn:
            powers = powers_over_audit_trail(conn)
    except OperationalError as exc:
        raise MigrationRefused(f"Could not sign in with DATABASE_URL: {exc.orig}") from exc
    if powers:
        raise MigrationRefused(
            f"The app's role {app.username} could switch off the audit trail's protection, because it "
            f"{', '.join(powers)}. Use another role in DATABASE_URL"
        )
    print(f"Schema up to date. The app's role {app.username} cannot switch off the audit trail's protection.")


def migrate_as_app(settings: Settings) -> None:
    url = make_url(settings.database_url)
    wait_for_database(url)
    config = alembic_config()
    needed = set(ScriptDirectory.from_config(config).get_heads())
    with create_engine(url, poolclass=NullPool).connect() as conn:
        current = set(MigrationContext.configure(conn).get_current_heads())
        allowed = may_change_schema(conn)
    if current == needed:
        print("Schema up to date.")
    elif allowed:
        command.upgrade(config, "head")
    else:
        raise MigrationRefused(
            f"The database is at {', '.join(current) or 'no revision'}, this version of Corvin needs "
            f"{', '.join(needed)}, and the role {url.username} may not change the schema. "
            "Run `python -m scripts.migrate` with MIGRATION_DATABASE_URL set "
            "(Docker Compose does that in its migrate service)"
        )


def main() -> int:
    settings = get_settings()
    try:
        if settings.migration_database_url:
            migrate_as_owner(settings)
        else:
            migrate_as_app(settings)
    except MigrationRefused as exc:
        print(f"{exc}.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
