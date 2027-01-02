"""Brief item C8: an incident nobody has confirmed still shows a deadline.

A statutory clock can be running while Corvin waits for a person to
confirm the classification. Until someone does, the incident page, the
dashboard and the API show provisional deadlines: the earliest each one
can fall if the incident is reportable, from the recorded awareness time
(NIS2 from the time its country's law uses). They are labelled as
provisional, never as confirmed or overdue, and they cover every regime
the settings say applies, whatever an unconfirmed run found. The page
lists the facts still missing that could change an open outcome.
Reminders escalate 12 hours before the earliest provisional deadline (12
hours after awareness for DORA), again REMINDER_SIGNOFF_LEAD_MINUTES
before it (20 hours after awareness by default) and when it passes.
"""

from datetime import datetime, timedelta

import pytest
from conftest import DEMO_WEBHOOK_PAYLOAD, PASSWORD, USERS, bearer, classify_and_confirm, post_webhook
from test_reminders import FakeChannel, reminder_events, send

AWARE = datetime.fromisoformat(DEMO_WEBHOOK_PAYLOAD["awareness_at"])  # 2026-03-10 08:15 UTC
DETECTED = datetime.fromisoformat(DEMO_WEBHOOK_PAYLOAD["detected_at"])  # 2026-03-10 08:00 UTC
MARK = AWARE + timedelta(hours=24)

# Some facts unknown, so DORA and NIS2 need human input on a run.
UNDECIDED_PAYLOAD = {
    **DEMO_WEBHOOK_PAYLOAD,
    "source_reference": "PS-UNDECIDED",
    "facts": {"critical_services_affected": True, "personal_data_involved": False},
}


@pytest.fixture()
def db(app_client):
    from app.database import get_session_factory

    session = get_session_factory()()
    yield session
    session.close()


def _login(client, role):
    resp = client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})
    assert resp.status_code in (200, 303), resp.text


def _settings(client, **changes):
    body = {
        "entity_name": "Demo Bank Oyj",
        "member_state": "FI",
        "entity_type": "credit_institution",
        "regimes": ["dora", "gdpr"],
        "default_timezone": "Europe/Helsinki",
        **changes,
    }
    resp = client.put("/api/config", json=body, headers=bearer(client, "admin"))
    assert resp.status_code == 200, resp.text


def _provisional(client, incident_id):
    return client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "analyst")).json()[
        "provisional"
    ]


def _section(page: str) -> str:
    start = page.index('id="provisional-heading"')
    return page[start : page.index("</section>", start)]


# --- incident page ------------------------------------------------------------


def test_new_incident_page_shows_provisional_deadlines(app_client):
    incident_id = post_webhook(app_client)["id"]
    _login(app_client, "analyst")
    section = _section(app_client.get(f"/incidents/{incident_id}").text)

    assert "Provisional deadlines" in section
    assert "not confirmed" in section
    # Settings not set, so every regime is shown, in Brussels time and UTC.
    assert "DORA initial notification" in section and "2026-03-11 09:15 CET" in section  # 24h
    assert "2026-03-11 08:15 UTC" in section
    assert "NIS2 early warning" in section and "2026-03-11 09:00 CET" in section  # from detection
    assert "GDPR supervisory authority notification" in section and "2026-03-13 09:15 CET" in section
    assert section.count('scope="row"') == 4  # NIS2's incident notification too
    assert "not a confirmed legal deadline" in section
    # A passed provisional deadline is not called overdue.
    assert "overdue" not in section.lower()
    assert "passed" in section


def test_missing_facts_that_could_change_the_outcome_are_listed(app_client):
    incident_id = post_webhook(app_client, UNDECIDED_PAYLOAD)["id"]
    app_client.post(f"/api/incidents/{incident_id}/classify", headers=bearer(app_client, "analyst"))
    _login(app_client, "analyst")
    section = _section(app_client.get(f"/incidents/{incident_id}").text)

    assert "Facts that could change the outcome" in section
    # Labels from the facts form, per regime that needs human input.
    assert "<strong>DORA</strong>" in section
    assert "needs human input" in section


def test_settings_decide_which_regimes_are_shown(app_client):
    _settings(app_client)  # the Finnish bank: DORA and GDPR, NIS2 displaced by DORA
    incident_id = post_webhook(app_client)["id"]
    _login(app_client, "analyst")
    section = _section(app_client.get(f"/incidents/{incident_id}").text)

    assert "2026-03-11 10:15 EET" in section  # DORA, Helsinki time
    assert "NIS2" not in section
    assert "GDPR supervisory authority notification" in section


def test_an_unconfirmed_not_reportable_run_does_not_hide_a_regime(app_client):
    payload = {**DEMO_WEBHOOK_PAYLOAD, "source_reference": "PS-NOPD"}
    payload["facts"] = {**DEMO_WEBHOOK_PAYLOAD["facts"], "personal_data_involved": False}
    incident_id = post_webhook(app_client, payload)["id"]
    run = app_client.post(f"/api/incidents/{incident_id}/classify", headers=bearer(app_client, "analyst"))
    assert run.json()["latest_classification"]["results"]["gdpr"]["result"] == "not_reportable"

    gdpr = [d for d in _provisional(app_client, incident_id)["deadlines"] if d["framework"] == "gdpr"]
    assert gdpr and gdpr[0]["unconfirmed_result"] == "not_reportable"


def test_confirmed_incident_shows_its_real_clocks_instead(app_client):
    incident_id = post_webhook(app_client)["id"]
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    _login(app_client, "analyst")
    page = app_client.get(f"/incidents/{incident_id}").text

    assert 'id="provisional-heading"' not in page
    assert "Deadline clocks" in page
    assert _provisional(app_client, incident_id) is None


def test_closed_incident_has_no_provisional_deadlines(app_client):
    incident_id = post_webhook(app_client)["id"]
    resp = app_client.post(
        f"/api/incidents/{incident_id}/close",
        json={"root_cause": "software_fault"},
        headers=bearer(app_client, "compliance"),
    )
    assert resp.status_code == 200, resp.text
    assert _provisional(app_client, incident_id) is None


def test_without_awareness_time_they_run_from_detection(app_client):
    # Only a manual incident can lack one: an alert's starts at its receipt (brief item H2).
    resp = app_client.post(
        "/api/incidents",
        json={
            "title": "Entered by hand",
            "detected_at": DETECTED.isoformat(),
            "facts": DEMO_WEBHOOK_PAYLOAD["facts"],
        },
        headers=bearer(app_client, "analyst"),
    )
    incident_id = resp.json()["id"]
    body = _provisional(app_client, incident_id)

    dora = next(d for d in body["deadlines"] if d["framework"] == "dora")
    assert dora["anchor_event"] == "detection"
    assert dora["due_at"] == (DETECTED + timedelta(hours=24)).isoformat()
    assert "awareness time is not recorded" in body["note"]


# --- API ----------------------------------------------------------------------


def test_api_lists_provisional_deadlines_and_missing_facts(app_client):
    incident_id = post_webhook(app_client, UNDECIDED_PAYLOAD)["id"]
    assert _provisional(app_client, incident_id)["missing_facts"] == {}  # no run yet
    app_client.post(f"/api/incidents/{incident_id}/classify", headers=bearer(app_client, "analyst"))
    body = _provisional(app_client, incident_id)

    first = body["deadlines"][0]  # soonest first: NIS2's early warning runs from detection
    assert first["framework"] == "nis2" and first["label"] == "Early warning"
    assert first["due_at"] == (DETECTED + timedelta(hours=24)).isoformat()
    assert first["provisional"] is True
    dora = next(d for d in body["deadlines"] if d["framework"] == "dora")
    assert dora["due_at"] == MARK.isoformat()
    assert dora["anchor_event"] == "awareness"
    assert "Article 5(1)(a)" in dora["basis"] and "Article 5(2)" in dora["basis"]
    assert dora["unconfirmed_result"] == "needs_human_input"
    assert "economic_impact_amount_eur" in body["missing_facts"]["dora"]
    assert "gdpr" not in body["missing_facts"]  # decided on the facts it has
    assert "not a confirmed legal deadline" in body["note"]


# --- dashboard ----------------------------------------------------------------


def test_dashboard_row_shows_the_provisional_deadline(app_client):
    incident_id = post_webhook(app_client)["id"]
    _login(app_client, "analyst")
    page = app_client.get("/").text
    link = page.index(f"/incidents/{incident_id}")
    row = page[page.rindex("<tr", 0, link) : page.index("</tr>", link)]

    assert "(provisional)" in row
    assert "NIS2 early warning" in row
    assert "overdue" not in row.lower()
    # Not counted as a statutory deadline.
    overdue = app_client.get("/dashboard?view=overdue").text
    assert f"/incidents/{incident_id}" not in overdue
    assert 'Overdue <span class="tab-count">0</span>' in overdue


def test_dashboard_sorts_an_undecided_incident_by_its_provisional_deadline():
    from types import SimpleNamespace

    from app.services import dashboard_service

    now = AWARE + timedelta(hours=20)
    soon = SimpleNamespace(deadline=SimpleNamespace(due_at=AWARE + timedelta(hours=24)))
    row = dashboard_service.DashboardRow(
        incident=SimpleNamespace(created_at=now),
        frameworks={},
        nearest=None,
        next_action=dashboard_service.NextAction("Confirm classification", "action"),
        is_overdue=False,
        is_due_soon=False,
        provisional=soon,
    )
    assert dashboard_service.urgency_key(row) == (1, soon.deadline.due_at.timestamp())


# --- escalation ---------------------------------------------------------------


def test_escalates_at_12_and_20_hours_and_when_it_passes(db, app_client):
    _settings(app_client)  # DORA: 24 hours from awareness
    incident_id = post_webhook(app_client, UNDECIDED_PAYLOAD)["id"]
    channel = FakeChannel()
    assert send(db, [channel], AWARE + timedelta(hours=11)) == []
    send(db, [channel], AWARE + timedelta(hours=12))
    send(db, [channel], AWARE + timedelta(hours=13))  # already sent: not again
    send(db, [channel], AWARE + timedelta(hours=20))
    send(db, [channel], MARK + timedelta(minutes=30))

    assert [s for s, _ in channel.sent] == [
        "Corvin: classification not confirmed, provisional deadline in 12h",
        "Corvin: classification not confirmed, provisional deadline in 4h",
        "Corvin: classification not confirmed, provisional deadline passed 30m ago",
    ]
    first = channel.sent[0][1]
    assert "DORA initial notification" in first
    assert "2026-03-11 10:15 EET" in first
    assert "not a confirmed legal deadline" in first
    assert f"/incidents/{incident_id}" in first
    kinds = [e.payload["kind"] for e in reminder_events(db)]
    assert kinds == ["signoff_halfway", "signoff_due_soon", "signoff_passed"]


def test_finnish_nis2_escalates_from_detection(db, app_client):
    _settings(app_client, entity_type="nis2_entity", regimes=["nis2"])
    detected = AWARE - timedelta(hours=10)
    payload = {**UNDECIDED_PAYLOAD, "source_reference": "PS-FI", "detected_at": detected.isoformat()}
    post_webhook(app_client, payload)
    channel = FakeChannel()
    send(db, [channel], detected + timedelta(hours=21))

    assert [s for s, _ in channel.sent] == [
        "Corvin: classification not confirmed, provisional deadline in 3h"
    ]
    assert "NIS2 early warning" in channel.sent[0][1]
