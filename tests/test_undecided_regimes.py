"""A confirmed classification can leave a regime undecided: a fact it needs
is unknown. Nobody has then settled that the regime is not reportable, so its
provisional deadline must stay in sight (brief item C8)."""

import re
from datetime import UTC, datetime, timedelta

import pytest
from conftest import PASSWORD, USERS, approve_checks, bearer, classify_and_confirm

MAJOR = {"critical_services_affected": True, "malicious_unauthorised_access": True}
NOT_MAJOR = {"critical_services_affected": False, "malicious_unauthorised_access": False}


@pytest.fixture
def client(app_client):
    app_client.put(
        "/api/config",
        headers=bearer(app_client, "admin"),
        json={"entity_type": "credit_institution", "member_state": "FI", "regimes": ["dora", "gdpr"]},
    )
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    return app_client


def _confirmed(client, facts, hours_ago=2):
    aware = datetime.now(UTC) - timedelta(hours=hours_ago)
    made = client.post(
        "/api/incidents",
        headers=bearer(client, "analyst"),
        json={"title": "Half decided", "awareness_at": aware.isoformat(), "facts": facts},
    ).json()
    classify_and_confirm(client, made["id"], bearer(client, "compliance"))
    return made["id"], aware


def _text(html):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


def test_an_undecided_regime_keeps_its_provisional_deadline(client):
    incident_id, aware = _confirmed(client, {**MAJOR, "personal_data_involved": True})
    body = client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "analyst")).json()
    assert body["status"] == "confirmed"
    [gdpr] = body["provisional"]["deadlines"]
    assert gdpr["framework"] == "gdpr"
    assert datetime.fromisoformat(gdpr["due_at"]) == aware + timedelta(hours=72)
    assert "undecided" in body["provisional"]["note"]

    page = _text(client.get(f"/incidents/{incident_id}").text)
    assert "GDPR supervisory authority notification (provisional)" in page
    assert "left GDPR undecided" in page
    assert "Likely risk to individuals" in page.split("Facts that could change the outcome")[1][:200]


def test_nothing_to_notify_is_never_said_while_a_regime_is_undecided(client):
    incident_id, _ = _confirmed(client, {**NOT_MAJOR, "personal_data_involved": True})
    row = _text(client.get("/dashboard").text).split("Half decided")[1]
    assert "Nothing to notify" not in row
    assert "Decide GDPR: facts are missing" in row


def test_the_statutory_deadline_comes_first_when_it_falls_earlier(client):
    _confirmed(client, {**MAJOR, "personal_data_involved": True})
    row = _text(client.get("/dashboard").text).split("Half decided")[1]
    assert "Draft DORA initial notification" in row


def test_it_goes_once_the_regime_is_decided(client):
    incident_id, _ = _confirmed(client, {**MAJOR, "personal_data_involved": True})
    client.patch(
        f"/api/incidents/{incident_id}/facts",
        headers=bearer(client, "analyst"),
        json={"facts": {**MAJOR, "personal_data_involved": False}},
    )
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    body = client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "analyst")).json()
    assert body["provisional"] is None


def test_a_reminder_about_an_undecided_regime_says_what_is_undecided(client):
    from app.config import get_settings
    from app.database import get_session_factory
    from app.models import Incident
    from app.services import profile_service, reminder_service

    incident_id, aware = _confirmed(
        client, {"critical_services_affected": True, "personal_data_involved": False}
    )
    now = aware + timedelta(hours=21)
    with get_session_factory()() as db:
        incident = db.get(Incident, incident_id)
        reminder = reminder_service._signoff_reminder(
            incident, now, timedelta(hours=4), profile_service.governing(db, incident)
        )
        assert reminder is not None
        subject, text = reminder_service.compose(reminder, now=now, tz_name="UTC", settings=get_settings())
    assert "DORA undecided" in subject and "left DORA undecided" in text
    assert "not confirmed for" not in text


def test_the_second_person_note_still_speaks_for_a_contested_regime(client):
    """Both reasons can hold at once; each is said once."""
    from app.services import clock_service

    incident_id, _ = _confirmed(
        client, {**NOT_MAJOR, "affected_clients_pct": 50, "personal_data_involved": True}
    )
    body = client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "analyst")).json()
    if not any(a["status"] == "pending" for a in body["approvals"]):
        pytest.skip("these facts leave nothing to check")
    assert clock_service.CHECK_PENDING_NOTE in body["provisional"]["note"]
    assert "undecided" in body["provisional"]["note"]
    approve_checks(client, incident_id)
    body = client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "analyst")).json()
    assert clock_service.CHECK_PENDING_NOTE not in body["provisional"]["note"]
