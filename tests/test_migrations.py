"""The Alembic migrations and the ORM must describe the same schema, so a
model change without a migration (or vice versa) fails here rather than in
production."""

from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext

ROOT = Path(__file__).resolve().parent.parent


def test_migrations_apply_cleanly_and_match_the_models(app_env):
    from app.database import Base, get_engine

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "head")

    engine = get_engine()
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == [], f"Models and migrations have drifted: {diff}"

    command.downgrade(cfg, "base")
    with engine.connect() as conn:
        remaining = [t for t in conn.dialect.get_table_names(conn) if t != "alembic_version"]
    assert remaining == []


def test_existing_polished_drafts_wait_for_acceptance_after_upgrade(app_env):
    """Migration 0006 on existing data: a model-polished draft not yet
    submitted needs a person to accept it; template-only and submitted
    drafts are left alone and can be exported as before."""
    from sqlalchemy import text

    from app.database import get_engine

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0005_user_must_change_password")

    engine = get_engine()
    now = "2026-03-10 08:00:00+00:00"
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO incidents (id, created_at, title, source, facts, status) "
                "VALUES ('i1', :now, 'Outage', 'manual', '{}', 'new')"
            ),
            {"now": now},
        )
        for draft_id, model, submitted in [
            ("polished", "claude-opus-5-5", None),
            ("template", "deterministic-template", None),
            ("sent", "claude-opus-5-5", now),
        ]:
            conn.execute(
                text(
                    "INSERT INTO drafts (id, created_at, incident_id, framework, stage, content, placeholders,"
                    " model_used, status, submitted_at) VALUES (:id, :now, 'i1', 'dora', 'dora_initial', 'x',"
                    " '[]', :model, 'generated', :submitted)"
                ),
                {"id": draft_id, "now": now, "model": model, "submitted": submitted},
            )

    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        review = dict(conn.execute(text("SELECT id, polish_review FROM drafts")).all())
    assert review == {"polished": "pending", "template": None, "sent": None}
    command.downgrade(cfg, "base")
