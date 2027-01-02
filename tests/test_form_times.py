"""Times typed into the forms.

They set the statutory deadlines, so a form must never store a time its user
did not mean: one they left alone, one that cannot be right, or one read in
another time zone than the one shown.
"""

import re

import pytest
from conftest import PASSWORD, USERS, bearer, post_webhook

ALERT = {
    "title": "Odd login",
    "description": "Three logins at night",
    "source_system": "phishing-scanner",
    "source_reference": "odd-1",
    "detected_at": "2026-03-10T08:00:41Z",
    "facts": {},
}


@pytest.fixture
def client(app_client):
    app_client.post("/login", data={"username": USERS["analyst"][0], "password": PASSWORD})
    return app_client


def _incident(client, incident_id):
    return client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "analyst")).json()


def _events(client, incident_id):
    events = client.get(f"/api/incidents/{incident_id}/audit", headers=bearer(client, "compliance")).json()
    return [e["event_type"] for e in events["events"]]


def _shown(page, field_id):
    return re.search(rf'id="{field_id}"[^>]*value="([^"]*)"', page).group(1)


def _create(client, **data):
    resp = client.post("/incidents/new", data={"title": "Outage", **data}, follow_redirects=False)
    found = re.match(r"/incidents/([0-9a-f-]{36})", resp.headers.get("location", ""))
    return resp, found and found.group(1)


def test_saving_facts_leaves_times_nobody_touched_alone(client):
    """The form shows minutes, the stored time has seconds. Sending the form
    back once counted as a new time, and so as confirming the awareness time."""
    incident_id = post_webhook(client, ALERT, confirm_awareness=False)["id"]
    before = _incident(client, incident_id)
    page = client.get(f"/incidents/{incident_id}").text
    client.post(
        f"/incidents/{incident_id}/facts",
        data={
            "time_zone": "Europe/Brussels",
            "detected_at": _shown(page, "edit-detected_at"),
            "awareness_at": _shown(page, "edit-awareness_at"),
            "personal_data_involved": "yes",
        },
    )
    after = _incident(client, incident_id)
    assert after["facts"] == {"personal_data_involved": True}
    assert (after["detected_at"], after["awareness_at"]) == (before["detected_at"], before["awareness_at"])
    assert after["awareness_confirmed_by"] is None
    assert "incident.timestamps_changed" not in _events(client, incident_id)
    assert "Nobody has confirmed the awareness time" in client.get(f"/incidents/{incident_id}").text


def test_confirming_the_time_as_shown_confirms_it_and_changes_nothing(client):
    incident_id = post_webhook(client, ALERT, confirm_awareness=False)["id"]
    before = _incident(client, incident_id)["awareness_at"]
    page = client.get(f"/incidents/{incident_id}").text
    client.post(
        f"/incidents/{incident_id}/awareness",
        data={"time_zone": "Europe/Brussels", "awareness_at": _shown(page, "awareness-at")},
    )
    assert _incident(client, incident_id)["awareness_at"] == before
    assert "incident.awareness_confirmed" in _events(client, incident_id)
    assert "incident.timestamps_changed" not in _events(client, incident_id)


@pytest.mark.parametrize(
    ("typed", "zone", "stored"),
    [
        ("2026-04-01T02:30", "Europe/Helsinki", "2026-03-31T23:30:00"),  # summer, +3
        ("2026-12-01T02:30", "Europe/Helsinki", "2026-12-01T00:30:00"),  # winter, +2
        ("2026-04-01T02:30", "UTC", "2026-04-01T02:30:00"),
        ("2026-10-25T00:30", "UTC", "2026-10-25T00:30:00"),  # 03:30 in Helsinki, the first time
        ("2026-10-25T01:30", "UTC", "2026-10-25T01:30:00"),  # 03:30 again, an hour later
    ],
)
def test_a_time_is_read_in_the_zone_chosen_next_to_it(client, monkeypatch, typed, zone, stored):
    monkeypatch.setattr("app.services.incident_service._now", _at("2026-12-20T12:00:00+00:00"))
    _, incident_id = _create(client, time_zone=zone, awareness_at=typed)
    assert _incident(client, incident_id)["awareness_at"].startswith(stored)


def _at(iso):
    from datetime import datetime

    return lambda: datetime.fromisoformat(iso)


@pytest.mark.parametrize(
    ("data", "why"),
    [
        ({"awareness_at": "yesterday"}, "not a date and time"),
        ({"detected_at": "2026-13-40T00:00"}, "not a date and time"),
        ({"awareness_at": "2090-01-01T10:00"}, "in the future"),
        ({"detected_at": "2090-01-01T10:00"}, "in the future"),
        ({"awareness_at": "0026-01-01T10:00"}, "check the year"),
        ({"awareness_at": "0001-01-01T00:00", "time_zone": "Europe/Helsinki"}, "check the year"),
        ({"awareness_at": "2026-10-25T03:30", "time_zone": "Europe/Helsinki"}, "happened twice"),
        ({"awareness_at": "2026-03-29T03:30", "time_zone": "Europe/Helsinki"}, "never happened"),
        ({"awareness_at": "2026-03-10T03:30", "time_zone": "Mars/Olympus"}, "time zone"),
    ],
)
def test_a_time_that_cannot_be_right_is_refused_and_explained(client, data, why):
    resp, incident_id = _create(client, **data)
    assert incident_id is None and resp.status_code == 422
    assert why in resp.text and "Nothing saved" in resp.text

    incident_id = post_webhook(client, ALERT, confirm_awareness=False)["id"]
    before = _incident(client, incident_id)
    refused = client.post(f"/incidents/{incident_id}/facts", data={**data, "personal_data_involved": "yes"})
    assert why in refused.text and "Nothing saved" in refused.text
    after = _incident(client, incident_id)
    assert (after["facts"], after["awareness_at"]) == (before["facts"], before["awareness_at"])


def test_the_api_refuses_a_time_in_the_future_too(client):
    headers = bearer(client, "analyst")
    made = client.post(
        "/api/incidents",
        headers=headers,
        json={"title": "x", "awareness_at": "2090-01-01T10:00:00Z", "facts": {}},
    )
    assert made.status_code == 422 and "in the future" in made.text
    incident_id = post_webhook(client, ALERT, confirm_awareness=False)["id"]
    changed = client.patch(
        f"/api/incidents/{incident_id}/facts",
        headers=headers,
        json={"facts": {}, "detected_at": "2090-01-01T10:00:00Z"},
    )
    assert changed.status_code == 422 and "in the future" in changed.text


def test_the_api_reads_a_time_without_an_offset_as_utc(client):
    made = client.post(
        "/api/incidents",
        headers=bearer(client, "analyst"),
        json={"title": "x", "awareness_at": "2026-03-10T08:00:00", "facts": {}},
    )
    assert made.status_code == 201 and made.json()["awareness_at"] == "2026-03-10T08:00:00+00:00"


def test_a_refused_new_incident_keeps_everything_typed(client):
    resp, _ = _create(
        client,
        title="Payment <outage>",
        description="Long text nobody wants to type twice",
        time_zone="UTC",
        detected_at="2026-03-10T08:00",
        awareness_at="2090-01-01T10:00",
        affected_clients_pct="12.5",
        personal_data_involved="yes",
    )
    page = resp.text
    assert 'value="Payment &lt;outage&gt;"' in page
    assert "Long text nobody wants to type twice" in page
    assert 'value="2026-03-10T08:00"' in page and 'value="2090-01-01T10:00"' in page
    assert re.search(r'<option value="UTC" selected>', page)
    assert 'value="12.5"' in page
    chosen = re.search(r'<select id="personal_data_involved".*?</select>', page, re.S).group(0)
    assert '<option value="yes" selected>' in chosen


def test_a_title_longer_than_the_column_is_refused(client):
    resp, _ = _create(client, title="x" * 301)
    assert resp.status_code == 422 and "300 characters" in resp.text


def test_the_forms_show_times_in_the_organisations_zone_and_offer_utc(client):
    incident_id = post_webhook(client, ALERT, confirm_awareness=False)["id"]
    page = client.get(f"/incidents/{incident_id}").text
    assert _shown(page, "edit-detected_at") == "2026-03-10T09:00"  # 08:00 UTC in Brussels
    for path in (f"/incidents/{incident_id}", "/incidents/new"):
        assert '<option value="Europe/Brussels" selected>' in client.get(path).text
