"""C4: closing an incident never drops a live statutory deadline.

With deadlines open, closing is refused on every path. Only a compliance
user can close it anyway, with a reason from a fixed list and a written
justification; the incident then sits on the "closed with exceptions"
register and its deadline reminders keep running.
"""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import unquote

import pytest
from conftest import (
    DEMO_WEBHOOK_PAYLOAD,
    DORA_V2_NOT_MET,
    PASSWORD,
    USERS,
    approve_checks,
    bearer,
    classify_and_confirm,
    post_webhook,
)
from sqlalchemy import select

from app.audit.service import verify_full_trail
from app.config import Settings
from app.models import AuditEvent, Incident, User
from app.services import incident_service, reminder_service

ROOT = Path(__file__).resolve().parent.parent
JUSTIFICATION = "Filed by phone with the FIN-FSA duty officer at 09:40, reference 2026-17."
CAUSE = {"root_cause": "software_fault"}
EXCEPTION = {**CAUSE, "exception": "reported_outside_corvin", "justification": JUSTIFICATION}
NOTHING_REPORTABLE = {
    **DEMO_WEBHOOK_PAYLOAD["facts"],
    **DORA_V2_NOT_MET,
    "critical_services_affected": False,
    "affected_clients_pct": 0,
    "affected_financial_counterparts_pct": 0,
    "downtime_minutes": 0,
    "member_states_affected_count": 1,
    "economic_impact_amount_eur": 0,
    "personal_data_involved": False,
    "severe_operational_disruption": False,
}


def _confirmed(client, facts=None) -> str:
    """The demo alert (DORA major, personal data involved) confirmed by
    compliance, so DORA and GDPR deadlines are open."""
    payload = {**DEMO_WEBHOOK_PAYLOAD, "facts": facts or DEMO_WEBHOOK_PAYLOAD["facts"]}
    incident_id = post_webhook(client, payload)["id"]
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    approve_checks(client, incident_id)  # a borderline decision's second-person check (C6)
    return incident_id


def _incident(client, incident_id) -> dict:
    return client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "compliance")).json()


def _close_api(client, incident_id, role, body=None):
    return client.post(f"/api/incidents/{incident_id}/close", headers=bearer(client, role), json=body)


def _login(client, role):
    client.cookies.clear()
    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})


@pytest.fixture
def app_db(app_client):
    """A session on the app's own database."""
    from app.database import get_session_factory

    with get_session_factory()() as db:
        yield db


def _close_events(db, incident_id):
    return (
        db.execute(
            select(AuditEvent).where(
                AuditEvent.incident_id == incident_id, AuditEvent.event_type == "incident.closed"
            )
        )
        .scalars()
        .all()
    )


def test_the_api_refuses_and_lists_the_open_deadlines(app_client, app_db):
    incident_id = _confirmed(app_client)
    resp = _close_api(app_client, incident_id, "analyst")
    assert resp.status_code == 409
    detail = resp.json()["detail"]
    assert "open statutory deadlines" in detail["message"]
    assert {d["framework"] for d in detail["open_deadlines"]} == {"dora", "gdpr"}
    assert _incident(app_client, incident_id)["status"] == "confirmed"
    assert _close_events(app_db, incident_id) == []


def test_the_dashboard_offers_no_plain_close_and_refuses_one(app_client):
    incident_id = _confirmed(app_client)
    _login(app_client, "analyst")
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "Closing this incident" in page and "DORA initial notification" in page
    assert ">Close incident</button>" not in page
    assert "A compliance or admin user can close it" in page
    assert 'name="exception"' not in page

    resp = app_client.post(f"/incidents/{incident_id}/close", follow_redirects=False)
    assert resp.status_code == 303
    assert "open statutory deadlines" in unquote(resp.headers["location"])
    assert _incident(app_client, incident_id)["status"] == "confirmed"


def test_an_analyst_cannot_close_with_an_exception(app_client):
    incident_id = _confirmed(app_client)
    resp = _close_api(app_client, incident_id, "analyst", EXCEPTION)
    assert resp.status_code == 403
    assert (
        resp.json()["detail"] == "Only compliance and admin users can close an incident with open deadlines"
    )
    assert _incident(app_client, incident_id)["status"] == "confirmed"


@pytest.mark.parametrize(
    "body, message",
    [
        (
            {**EXCEPTION, "exception": "we_felt_like_it"},
            "Choose one of the listed reasons",
        ),
        ({**EXCEPTION, "justification": "  sent it  "}, "at least 20 characters"),
    ],
)
def test_an_exception_needs_a_listed_reason_and_a_justification(app_client, body, message):
    incident_id = _confirmed(app_client)
    resp = _close_api(app_client, incident_id, "compliance", body)
    assert resp.status_code == 422 and message in resp.json()["detail"]
    assert _incident(app_client, incident_id)["status"] == "confirmed"


def test_compliance_closes_with_an_exception_on_the_record(app_client, app_db):
    incident_id = _confirmed(app_client)
    resp = _close_api(app_client, incident_id, "compliance", EXCEPTION)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "closed"
    assert body["closure_exception"] == "reported_outside_corvin"
    assert body["closure_justification"] == JUSTIFICATION
    assert body["closed_by"] and body["closed_at"]

    (event,) = _close_events(app_db, incident_id)
    assert event.payload["exception"] == "reported_outside_corvin"
    assert event.payload["justification_sha256"] == hashlib.sha256(JUSTIFICATION.encode()).hexdigest()
    assert {d["framework"] for d in event.payload["open_deadlines"]} == {"dora", "gdpr"}
    assert "Reported to the authority outside Corvin" in event.summary
    assert JUSTIFICATION not in event.summary
    assert verify_full_trail(app_db).ok


def test_the_dashboard_exception_form_and_the_register(app_client):
    incident_id = _confirmed(app_client)
    _login(app_client, "compliance")
    page = app_client.get(f"/incidents/{incident_id}").text
    for code in incident_service.CLOSURE_EXCEPTIONS:
        # One of them is only for a combined incident from the repeat check.
        assert (f'value="{code}"' in page) is (code != incident_service.NOT_A_REPEAT)

    resp = app_client.post(f"/incidents/{incident_id}/close", data=EXCEPTION, follow_redirects=False)
    assert resp.status_code == 303 and "closed with an exception" in unquote(resp.headers["location"])

    page = app_client.get(f"/incidents/{incident_id}").text
    assert "Closure exception" in page and JUSTIFICATION in page
    assert "reminders keep running until each submission is recorded" in page

    register = app_client.get("/dashboard?view=exceptions").text
    assert f"/incidents/{incident_id}" in register
    assert "Closed with an exception; GDPR supervisory authority notification still open" in register
    assert re.search(r"Closed with exceptions\s*<span class=\"tab-count\">1</span>", register)


def test_a_normal_closure_is_not_on_the_register(app_client):
    incident_id = _confirmed(app_client, NOTHING_REPORTABLE)
    resp = _close_api(app_client, incident_id, "analyst", EXCEPTION)  # nothing open: no exception kept
    assert resp.status_code == 200 and resp.json()["closure_exception"] is None
    assert resp.json()["closed_at"]
    _login(app_client, "compliance")
    assert f"/incidents/{incident_id}" not in app_client.get("/dashboard?view=exceptions").text
    assert f"/incidents/{incident_id}" in app_client.get("/dashboard?view=closed").text


def test_reminders_keep_running_after_an_exception_closure(app_client, app_db):
    with_exception = _confirmed(app_client)
    assert _close_api(app_client, with_exception, "compliance", EXCEPTION).status_code == 200
    resolved = post_webhook(
        app_client, {**DEMO_WEBHOOK_PAYLOAD, "source_reference": "other", "facts": NOTHING_REPORTABLE}
    )["id"]
    classify_and_confirm(app_client, resolved, bearer(app_client, "compliance"))
    approve_checks(app_client, resolved)
    assert _close_api(app_client, resolved, "analyst", CAUSE).status_code == 200

    later = datetime.now(UTC) + timedelta(days=60)
    due = reminder_service.find_due_reminders(app_db, later)
    assert {r.incident.id for r in due} == {with_exception}
    assert {r.framework for r in due} == {"dora", "gdpr"}
    subject, text = reminder_service.compose(
        due[0], now=later, settings=Settings(), tz_name="Europe/Helsinki"
    )
    assert "closed with an exception (Reported to the authority outside Corvin)" in text


def test_only_the_incident_service_closes_incidents():
    """No other path (route, bulk action, job, raw SQL) can set the status
    to closed and so skip the check."""
    sets_closed = re.compile(r"status\s*=\s*IncidentStatus\.CLOSED\b")
    writers = {}
    for path in (ROOT / "app").rglob("*.py"):
        source = path.read_text()
        if found := sets_closed.findall(source):
            writers[path.relative_to(ROOT).as_posix()] = len(found)
        if path.relative_to(ROOT).as_posix() == "app/services/incident_lock.py":
            # The one UPDATE of incidents allowed: the row lock that keeps a
            # double click from recording twice (brief item M8). It sets
            # nothing but created_at to itself.
            assert re.findall(r"\.values\(([^)]*)\)", source) == [
                "created_at=Incident.created_at",
                "entity_name=CustomerConfig.entity_name",
            ]
            continue
        assert not re.search(r"update\(\s*Incident\b|UPDATE\s+incidents", source, re.I), path
    assert writers == {"app/services/incident_service.py": 1}


def test_the_service_refuses_on_its_own(app_client, app_db):
    incident_id = _confirmed(app_client)
    incident = app_db.get(Incident, incident_id)
    analyst = app_db.execute(select(User).where(User.email == USERS["analyst"][0])).scalar_one()
    with pytest.raises(incident_service.ClosureBlockedError) as caught:
        incident_service.close_incident(app_db, incident, actor=analyst)
    assert {o.framework for o in caught.value.open_deadlines} == {"dora", "gdpr"}
