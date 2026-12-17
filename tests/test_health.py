"""/healthz answers 200 only when the database does, and names the schema's
migration revision."""

from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parent.parent


def test_healthy_with_a_schema_from_create_all(app_client):
    resp = app_client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "database": "ok", "migration": None}


def test_reports_the_migration_revision(app_env):
    from app.main import app

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "head")
    head = ScriptDirectory.from_config(cfg).get_current_head()
    try:
        with TestClient(app) as client:
            body = client.get("/healthz").json()
        assert body["status"] == "ok" and body["migration"] == head
    finally:
        command.downgrade(cfg, "base")


def test_unavailable_when_the_database_is_down(app_client, tmp_path, caplog):
    from app.database import get_db
    from app.main import app

    # A SQLite file in a directory that doesn't exist cannot be opened.
    engine = create_engine(f"sqlite:///{tmp_path / 'missing' / 'db.sqlite'}")
    broken = sessionmaker(bind=engine)

    def broken_db():
        db = broken()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = broken_db
    try:
        resp = app_client.get("/healthz")
    finally:
        app.dependency_overrides.pop(get_db)
        engine.dispose()
    assert resp.status_code == 503
    assert resp.json() == {"status": "unavailable", "database": "unreachable"}
    # The reason goes to the log, not to whoever asked.
    assert "unable to open database file" not in resp.text
    assert "database unreachable" in caplog.text
