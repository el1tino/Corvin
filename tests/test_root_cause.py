"""Closing an incident records what caused it, from a fixed list.

The check for repeat incidents groups by it. Incidents closed before Corvin
asked have none, and are shown as having none rather than a guess.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from test_closure import EXCEPTION, NOTHING_REPORTABLE, _close_api, _confirmed, _incident, _login

from app.audit.service import verify_full_trail
from app.models import AuditEvent, Incident

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def app_db(app_client):
    from app.database import get_session_factory

    with get_session_factory()() as db:
        yield db


@pytest.mark.parametrize("body", [None, {}, {"root_cause": ""}, {"root_cause": "gremlins"}])
def test_an_incident_is_not_closed_without_a_listed_root_cause(app_client, body):
    incident_id = _confirmed(app_client, NOTHING_REPORTABLE)
    resp = _close_api(app_client, incident_id, "analyst", body)
    assert resp.status_code == 422 and "root cause" in resp.json()["detail"]
    assert _incident(app_client, incident_id)["status"] == "confirmed"

    _login(app_client, "analyst")
    resp = app_client.post(f"/incidents/{incident_id}/close", data=body or {}, follow_redirects=False)
    assert "root cause" in unquote(resp.headers["location"])
    assert _incident(app_client, incident_id)["status"] == "confirmed"


def test_nor_with_an_exception(app_client):
    incident_id = _confirmed(app_client)
    body = {k: v for k, v in EXCEPTION.items() if k != "root_cause"}
    resp = _close_api(app_client, incident_id, "compliance", body)
    assert resp.status_code == 422 and "root cause" in resp.json()["detail"]


def test_open_deadlines_are_named_first(app_client):
    """Someone who can't close it yet is told so, not asked for a cause."""
    incident_id = _confirmed(app_client)
    assert _close_api(app_client, incident_id, "analyst", {}).status_code == 409


def test_the_root_cause_is_stored_and_in_the_trail(app_client, app_db):
    incident_id = _confirmed(app_client, NOTHING_REPORTABLE)
    resp = _close_api(app_client, incident_id, "analyst", {"root_cause": "software_fault"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["root_cause"] == "software_fault"
    event = app_db.query(AuditEvent).filter_by(incident_id=incident_id, event_type="incident.closed").one()
    assert event.payload["root_cause"] == "software_fault"
    assert "Root cause: Software fault" in event.summary
    assert verify_full_trail(app_db).ok
    # Changing it in the database shows.
    app_db.execute(text("UPDATE incidents SET root_cause = 'human_error' WHERE id = :i"), {"i": incident_id})
    result = verify_full_trail(app_db)
    assert not result.ok and "root_cause" in result.detail


def test_the_page_asks_for_it_and_shows_it(app_client):
    from app.services.incident_service import ROOT_CAUSES

    incident_id = _confirmed(app_client, NOTHING_REPORTABLE)
    _login(app_client, "compliance")
    page = app_client.get(f"/incidents/{incident_id}").text
    for code, label in ROOT_CAUSES.items():
        assert f'<option value="{code}">{label}</option>' in page
    app_client.post(f"/incidents/{incident_id}/close", data={"root_cause": "supplier_failure"})
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "<dt>Root cause</dt>" in page and ROOT_CAUSES["supplier_failure"] in page

    # Reopened, the earlier answer is offered again, for whoever closes it next to keep or change.
    app_client.post(
        f"/incidents/{incident_id}/reopen", data={"reason": "The supplier's own report blames our setup."}
    )
    page = app_client.get(f"/incidents/{incident_id}").text
    assert '<option value="supplier_failure" selected>' in page
    app_client.post(f"/incidents/{incident_id}/close", data={"root_cause": "failed_change"})
    assert _incident(app_client, incident_id)["root_cause"] == "failed_change"


def test_an_incident_closed_earlier_is_shown_as_having_none(app_client, app_db):
    incident_id = _confirmed(app_client, NOTHING_REPORTABLE)
    _close_api(app_client, incident_id, "analyst", {"root_cause": "software_fault"})
    app_db.get(Incident, incident_id).root_cause = None  # as before the migration
    app_db.commit()
    assert _incident(app_client, incident_id)["root_cause"] is None
    _login(app_client, "analyst")
    page = app_client.get(f"/incidents/{incident_id}").text
    assert re.search(r"<dt>Root cause</dt>\s*<dd>Not recorded", page)


def test_the_migration_guesses_nothing(app_env):
    from app.database import get_engine

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "0022_drop_ai_consent")
    with get_engine().begin() as conn:
        conn.execute(
            text(
                "INSERT INTO incidents (id, title, description, source, source_system, facts, status,"
                " created_at, closed_at) VALUES ('old-incident', 'Closed earlier', '', 'MANUAL', '', '{}',"
                " 'CLOSED', '2026-12-01 09:00:00+00:00', '2026-12-02 09:00:00+00:00')"
            )
        )
    command.upgrade(cfg, "head")
    with get_engine().connect() as conn:
        row = conn.execute(text("SELECT status, root_cause FROM incidents")).one()
    assert tuple(row) == ("CLOSED", None)
    command.downgrade(cfg, "base")


def test_the_list_fits_any_country():
    """Other countries come later, so nothing in it names an EU law."""
    from app.services.incident_service import ROOT_CAUSES

    for label in ROOT_CAUSES.values():
        assert not re.search(r"\b(EU|DORA|NIS2|GDPR|Article|Directive|Regulation)\b", label)
    assert "not_established" in ROOT_CAUSES  # nobody is made to name a cause they don't know
