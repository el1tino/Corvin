"""Two database roles (brief item M4): the tables' owner runs the migrations,
and the app signs in as a role that cannot switch off the audit triggers.

The rest of the suite proves the other half on Postgres: conftest.py runs the
whole app as that role, so a privilege it needs and lacks fails there."""

from pathlib import Path

import pytest
import yaml
from alembic import command
from conftest import APP_ROLE, DB_OVERRIDE, ON_POSTGRES, owner_engine, reset_runtime_caches
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, make_url, text
from sqlalchemy.exc import DBAPIError

from app.audit.service import append_event, list_all_events, verify_full_trail
from app.database import Base
from app.db_roles import APP_PRIVILEGES, powers_over_audit_trail
from app.models import Incident, IncidentSource
from scripts import migrate

ROOT = Path(__file__).resolve().parent.parent
needs_postgres = pytest.mark.skipif(not ON_POSTGRES, reason="only Postgres has roles")


def _url(**changes) -> str:
    return make_url(DB_OVERRIDE).set(**changes).render_as_string(hide_password=False)


def _use(monkeypatch, *, owner: str | None, app: str, **env: str) -> None:
    monkeypatch.setenv("DATABASE_URL", app)
    if owner:
        monkeypatch.setenv("MIGRATION_DATABASE_URL", owner)
    else:
        monkeypatch.delenv("MIGRATION_DATABASE_URL", raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    reset_runtime_caches()


def _as_owner(*statements: str) -> None:
    engine = owner_engine()
    with engine.begin() as conn:
        for statement in statements:
            conn.execute(text(statement))
    engine.dispose()


@pytest.fixture()
def split(app_env, monkeypatch):
    """The database as `python -m scripts.migrate` leaves it, and the
    environment as the running app has it: without the owner's login."""
    app_url = _url(username=APP_ROLE, password=APP_ROLE)
    _use(monkeypatch, owner=DB_OVERRIDE, app=app_url)
    assert migrate.main() == 0
    _use(monkeypatch, owner=None, app=app_url)
    yield
    _use(monkeypatch, owner=None, app=DB_OVERRIDE)
    command.downgrade(migrate.alembic_config(), "base")


@needs_postgres
@pytest.mark.parametrize(
    "statement",
    [
        "ALTER TABLE audit_events DISABLE TRIGGER ALL",
        "ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_delete",
        "DROP TRIGGER audit_events_no_update ON audit_events",
        "DROP TRIGGER audit_content_no_update ON audit_content",
        "CREATE OR REPLACE FUNCTION audit_refuse_change() RETURNS trigger LANGUAGE plpgsql"
        " AS 'BEGIN RETURN NULL; END'",
        "SET session_replication_role = replica",
        "UPDATE audit_events SET summary = 'tampered'",
        "DELETE FROM audit_events",
        "TRUNCATE audit_events CASCADE",
        "UPDATE audit_content SET ciphertext = 'tampered'",
        "UPDATE audit_chain_head SET seq = 0",
        "DELETE FROM audit_chain_head",
        "DROP TABLE audit_events CASCADE",
        "ALTER TABLE audit_events RENAME TO old_events",
        "DROP SCHEMA public CASCADE",
        "CREATE TABLE audit_events_copy (id integer)",
        "DELETE FROM incidents",
    ],
)
def test_the_app_cannot_get_around_the_audit_trail(split, statement):
    from app.database import get_session_factory

    with get_session_factory()() as db:
        incident = Incident(title="Kept", source=IncidentSource.MANUAL, facts={})
        db.add(incident)
        db.flush()
        append_event(db, event_type="incident.created", summary="original", incident_id=incident.id)
        db.commit()
        with pytest.raises(DBAPIError, match="must be owner|permission denied|append-only"):
            db.execute(text(statement))
        db.rollback()
        assert [event.summary for event in list_all_events(db)][:1] == ["original"]
        assert verify_full_trail(db).ok


@needs_postgres
def test_production_starts_on_the_apps_role_and_not_on_the_owners(split, monkeypatch, caplog):
    from app.main import app

    monkeypatch.setenv("APP_ENV", "production")
    reset_runtime_caches()
    with TestClient(app) as client:
        assert client.get("/healthz").json()["status"] == "ok"
    assert "undo the audit trail's protection" not in caplog.text

    _use(monkeypatch, owner=None, app=DB_OVERRIDE)
    with pytest.raises(RuntimeError, match="the role in DATABASE_URL is a superuser"), TestClient(app):
        pass

    monkeypatch.setenv("APP_ENV", "development")
    reset_runtime_caches()
    with TestClient(app):
        assert "the role in DATABASE_URL is a superuser. Fine for a demo" in caplog.text


def test_production_refuses_the_owners_login_in_the_apps_environment(app_env, monkeypatch):
    from app.main import app

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("MIGRATION_DATABASE_URL", "postgresql+psycopg://owner:secret@db/corvin")
    reset_runtime_caches()
    with pytest.raises(RuntimeError, match="MIGRATION_DATABASE_URL") as refused, TestClient(app):
        pass
    assert "secret" not in str(refused.value)


def test_production_refuses_when_the_role_cannot_be_checked(app_env, tmp_path, monkeypatch):
    from app.main import app

    nobody_there = "postgresql+psycopg://app:pw@127.0.0.1:1/corvin?connect_timeout=2"
    _use(monkeypatch, owner=None, app=nobody_there, APP_ENV="production")
    with pytest.raises(RuntimeError, match="could not be checked"), TestClient(app):
        pass
    _use(monkeypatch, owner=None, app=DB_OVERRIDE or f"sqlite:///{tmp_path / 'app.db'}")


def test_production_refuses_sqlite(app_env, tmp_path, monkeypatch, caplog):
    """Only Postgres has the triggers that stop an audit event being changed
    or deleted, so SQLite is for development and tests."""
    from app.main import app

    _use(monkeypatch, owner=None, app=f"sqlite:///{tmp_path / 'prod.db'}", APP_ENV="production")
    with (
        pytest.raises(RuntimeError, match="the database is sqlite.*production needs Postgres"),
        TestClient(app),
    ):
        pass
    _use(monkeypatch, owner=None, app=f"sqlite:///{tmp_path / 'dev.db'}", APP_ENV="development")
    with TestClient(app):
        assert "production needs Postgres" not in caplog.text
    _use(monkeypatch, owner=None, app=DB_OVERRIDE or f"sqlite:///{tmp_path / 'app.db'}")


@needs_postgres
@pytest.mark.parametrize(
    ("give", "take", "power"),
    [
        ("GRANT {owner} TO {app}", "REVOKE {owner} FROM {app}", "owns the audit tables"),
        ("ALTER ROLE {app} CREATEROLE", "ALTER ROLE {app} NOCREATEROLE", "may create roles"),
        (
            "GRANT CREATE ON SCHEMA public TO {app}",
            "REVOKE CREATE ON SCHEMA public FROM {app}",
            "may create tables and functions",
        ),
        (
            "GRANT SET ON PARAMETER session_replication_role TO {app}",
            "REVOKE SET ON PARAMETER session_replication_role FROM {app}",
            "may set session_replication_role",
        ),
        (
            "ALTER FUNCTION audit_refuse_change() OWNER TO {app}",
            "ALTER FUNCTION audit_refuse_change() OWNER TO {owner}",
            "owns the functions their triggers call",
        ),
    ],
)
def test_every_way_around_the_triggers_is_named(split, give, take, power):
    from app.database import get_engine

    names = {"owner": make_url(DB_OVERRIDE).username, "app": APP_ROLE}
    with get_engine().connect() as conn:
        assert powers_over_audit_trail(conn) == []
    _as_owner(give.format(**names))
    try:
        with get_engine().connect() as conn:
            assert any(found.startswith(power) for found in powers_over_audit_trail(conn))
    finally:
        _as_owner(take.format(**names))


@needs_postgres
def test_the_app_role_alone_only_checks_that_the_schema_is_current(split, monkeypatch, capsys):
    app_url = _url(username=APP_ROLE, password=APP_ROLE)
    assert migrate.main() == 0
    assert "Schema up to date." in capsys.readouterr().out

    _use(monkeypatch, owner=DB_OVERRIDE, app=app_url)
    command.downgrade(migrate.alembic_config(), "0019_record_commitments")
    _use(monkeypatch, owner=None, app=app_url)
    assert migrate.main() == 1
    message = capsys.readouterr().err
    assert "The database is at 0019_record_commitments" in message and "MIGRATION_DATABASE_URL" in message


@needs_postgres
def test_an_owner_that_is_no_superuser_works_once_the_app_role_exists(app_env, monkeypatch, capsys):
    """A managed Postgres: the owner may not create roles, so an
    administrator makes the app's role and migrate does the rest."""
    owner, new_app = "corvin_test_owner", "corvin_test_app2"
    _as_owner(f"CREATE ROLE {owner} LOGIN PASSWORD 'x'", f"GRANT CREATE ON SCHEMA public TO {owner}")
    # A version table left by another test belongs to someone else.
    _as_owner("DROP TABLE IF EXISTS alembic_version")
    owner_url, app_url = _url(username=owner, password="x"), _url(username=new_app, password="p@ss%w:rd")
    try:
        _use(monkeypatch, owner=owner_url, app=app_url)
        assert migrate.main() == 1
        assert f"could not set up the app's role {new_app}" in capsys.readouterr().err

        _as_owner(f"CREATE ROLE {new_app} LOGIN PASSWORD 'p@ss%w:rd'")
        assert migrate.main() == 0
        engine = create_engine(app_url)
        with engine.connect() as conn:
            assert conn.scalar(text("SELECT count(*) FROM incidents")) == 0
        engine.dispose()
    finally:
        _use(monkeypatch, owner=None, app=DB_OVERRIDE)
        _as_owner(f"DROP OWNED BY {owner} CASCADE", f"DROP ROLE {owner}")
        _as_owner(f"DROP ROLE IF EXISTS {new_app}")


@needs_postgres
def test_migrate_creates_the_app_role_and_can_sign_in_as_it(app_env, monkeypatch, capsys):
    """The password needs URL encoding, and reaches the server hashed."""
    role = "corvin_test_app3"
    app_url = _url(username=role, password="p@ss%w:rd")
    try:
        _use(monkeypatch, owner=DB_OVERRIDE, app=app_url)
        assert migrate.main() == 0
        assert f"Created the app's database role {role}." in capsys.readouterr().out
        assert migrate.main() == 0  # again: nothing to do, nothing lost
        assert "Created" not in capsys.readouterr().out
        # The database it names must be the one just migrated.
        _use(monkeypatch, owner=DB_OVERRIDE, app=_url(username=role, password="x", database="no_such_db"))
        assert migrate.main() == 1
        assert "Could not sign in with DATABASE_URL" in capsys.readouterr().err
    finally:
        _use(monkeypatch, owner=None, app=DB_OVERRIDE)
        command.downgrade(migrate.alembic_config(), "base")
        _as_owner(f"DROP OWNED BY {role} CASCADE", f"DROP ROLE {role}")


@needs_postgres
def test_migrate_refuses_an_app_role_with_too_much_power(split, monkeypatch, capsys):
    app_url = _url(username=APP_ROLE, password=APP_ROLE)
    _as_owner(f"ALTER ROLE {APP_ROLE} CREATEROLE")
    try:
        _use(monkeypatch, owner=DB_OVERRIDE, app=app_url)
        assert migrate.main() == 1
        assert "because it may create roles" in capsys.readouterr().err
    finally:
        _as_owner(f"ALTER ROLE {APP_ROLE} NOCREATEROLE")
        _use(monkeypatch, owner=None, app=app_url)


def test_a_single_role_migrates_as_before(app_env, capsys):
    """Development and SQLite: no owner's login, one role for everything."""
    assert migrate.main() == 0
    assert migrate.main() == 0
    assert "Schema up to date." in capsys.readouterr().out
    command.downgrade(migrate.alembic_config(), "base")


OWNER, APP = "postgresql+psycopg://corvin:s3cret@db/corvin", "postgresql+psycopg://corvin_app:x@db/corvin"


@pytest.mark.parametrize(
    ("owner", "app", "env", "message"),
    [
        (OWNER, "sqlite:///x.db", {}, "Postgres only"),
        (OWNER, OWNER, {}, "must name two roles"),
        (OWNER, "postgresql+psycopg://db/corvin", {}, "must name two roles"),
        (OWNER.replace("s3cret", "corvin"), APP, {"APP_ENV": "production"}, "is published in this"),
    ],
)
def test_migrate_refuses_logins_that_do_not_separate_anything(
    app_env, monkeypatch, capsys, owner, app, env, message
):
    _use(monkeypatch, owner=owner, app=app, **env)
    assert migrate.main() == 1  # refused before connecting: there is no host "db" here
    error = capsys.readouterr().err
    assert message in error and "s3cret" not in error
    _use(monkeypatch, owner=None, app=DB_OVERRIDE or "sqlite://")


def test_it_gives_up_when_the_database_never_answers(app_env, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(migrate.time, "sleep", lambda _: None)
    with pytest.raises(migrate.MigrationRefused, match="never became ready"):
        migrate.wait_for_database(make_url(f"sqlite:///{tmp_path / 'missing' / 'x.db'}"), attempts=2)
    assert "retrying" in capsys.readouterr().out


def test_a_password_with_a_percent_sign_reaches_the_migrations(app_env, monkeypatch, tmp_path):
    """configparser reads % as interpolation; a URL-encoded password has one."""
    _use(monkeypatch, owner=None, app=f"sqlite:///{tmp_path / 'per%25cent.db'}")
    command.upgrade(migrate.alembic_config(), "head")
    assert (tmp_path / "per%cent.db").exists()


def test_every_table_has_its_privileges_decided():
    # A new table must be added to APP_PRIVILEGES, or the app cannot use it.
    assert set(APP_PRIVILEGES) == set(Base.metadata.tables) | {"alembic_version"}
    for table in ("audit_events", "audit_chain_head"):
        assert not {"DELETE", "TRUNCATE", "TRIGGER"} & set(APP_PRIVILEGES[table])
    assert "UPDATE" not in APP_PRIVILEGES["audit_events"] + APP_PRIVILEGES["audit_content"]


def test_compose_gives_the_owners_login_to_the_migrate_service_only():
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]
    assert services["migrate"]["environment"]["MIGRATION_DATABASE_URL"].startswith(
        "postgresql+psycopg://corvin:"
    )
    assert services["web"]["depends_on"]["migrate"]["condition"] == "service_completed_successfully"
    for name in ("web", "worker"):
        env = services[name]["environment"]
        assert make_url(env["DATABASE_URL"].split("${")[0] + "x@db/corvin").username == "corvin_app"
        # Set to nothing, so a value in .env (env_file) does not reach the app.
        assert env["MIGRATION_DATABASE_URL"] == "" and env["CORVIN_DB_OWNER_PASSWORD"] == ""
