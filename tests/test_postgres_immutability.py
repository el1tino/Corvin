"""The audit table's second layer of tamper evidence lives in Postgres
itself (triggers in migration 0010), so it can only be exercised against a
real Postgres. Skipped on SQLite; CI runs it in the Postgres job.

Before 0010 the table had DO INSTEAD NOTHING rules: UPDATE and DELETE
were silently ignored and TRUNCATE, which rules never see, emptied the
table. Now every one of them raises, so a tamper attempt fails loudly."""

import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.audit.service import append_event, verify_full_trail
from app.models import Incident, IncidentSource

ROOT = Path(__file__).resolve().parent.parent

pytestmark = pytest.mark.skipif(
    not os.environ.get("CORVIN_TEST_DATABASE_URL", "").startswith("postgresql"),
    reason="database-level triggers only exist on Postgres",
)

TAMPERING = (
    "UPDATE audit_events SET summary = 'tampered'",
    "DELETE FROM audit_events",
    "TRUNCATE audit_events",
    "TRUNCATE incidents CASCADE",
    "UPDATE audit_chain_head SET seq = 0",
    "DELETE FROM audit_chain_head",
    "TRUNCATE audit_chain_head",
)


@pytest.fixture()
def migrated(app_env):
    from app.database import get_session_factory

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "head")
    db = get_session_factory()()
    try:
        incident = Incident(title="Immutable", source=IncidentSource.MANUAL, facts={})
        db.add(incident)
        db.flush()
        append_event(db, event_type="incident.created", summary="original", incident_id=incident.id)
        # The commit also appends the event that commits the incident record (H4).
        db.commit()
        yield db
    finally:
        db.close()
        command.downgrade(cfg, "base")


@pytest.mark.parametrize("statement", TAMPERING)
def test_raw_sql_tampering_raises_and_changes_nothing(migrated, statement):
    db = migrated
    # A client with direct SQL access tries to rewrite or erase history.
    with pytest.raises(DBAPIError, match="append-only"):
        db.execute(text(statement))
        db.commit()
    db.rollback()

    summaries = db.execute(text("SELECT summary FROM audit_events ORDER BY seq")).scalars().all()
    assert summaries == ["original", "Committed 1 record(s) to the trail: incident"]
    assert db.execute(text("SELECT seq FROM audit_chain_head")).scalar_one() == 2
    assert verify_full_trail(db).ok


def test_appending_still_works_after_a_refused_tamper_attempt(migrated):
    db = migrated
    with pytest.raises(DBAPIError):
        db.execute(text("TRUNCATE audit_events"))
    db.rollback()
    append_event(db, event_type="incident.note", summary="later")
    db.commit()
    assert db.execute(text("SELECT count(*) FROM audit_events")).scalar_one() == 3
    assert verify_full_trail(db).ok
