"""Reminders before sign-off.

While a classification is not confirmed no deadline clock runs, so the
deadline reminders are silent. These reminders fill that gap without
claiming a legal deadline. They count down to the earliest provisional
24-hour deadline (brief item C8): 12 hours before it, again
REMINDER_SIGNOFF_LEAD_MINUTES (default 4 hours) before it and when it
passes, all worded "classification not confirmed" and "provisional". An
open incident with no awareness time gets its own reminder, since no clock
can start. tests/test_provisional_deadlines.py covers the 12-hour step and
the Finnish and DORA-only settings.
"""

from datetime import datetime, timedelta

import pytest
from conftest import DEMO_WEBHOOK_PAYLOAD, bearer, post_webhook
from test_reminders import FakeChannel, reminder_events, send

DETECTED = datetime.fromisoformat(DEMO_WEBHOOK_PAYLOAD["detected_at"])
# Settings not set, so NIS2 counts and its early warning runs from the
# earlier of detection and awareness: the earliest provisional deadline.
MARK = DETECTED + timedelta(hours=24)


@pytest.fixture()
def db(app_client):
    from app.database import get_session_factory

    session = get_session_factory()()
    yield session
    session.close()


@pytest.fixture()
def unconfirmed_id(app_client):
    incident = post_webhook(app_client)
    app_client.post(f"/api/incidents/{incident['id']}/classify", headers=bearer(app_client, "compliance"))
    return incident["id"]


def test_default_is_four_hours_before_the_24_hour_mark():
    from app.config import Settings

    assert Settings().reminder_signoff_lead_minutes == 240


def test_reminds_before_and_when_the_provisional_deadline_passes(db, unconfirmed_id):
    channel = FakeChannel()
    assert send(db, [channel], MARK - timedelta(hours=13)) == []  # more than 12 hours to go
    send(db, [channel], MARK - timedelta(hours=3))
    send(db, [channel], MARK - timedelta(hours=2))  # already sent: not again
    send(db, [channel], MARK + timedelta(minutes=30))
    send(db, [channel], MARK + timedelta(hours=3))  # already sent: not again

    subjects = [s for s, _ in channel.sent]
    assert subjects == [
        "Corvin: classification not confirmed, provisional deadline in 3h",
        "Corvin: classification not confirmed, provisional deadline passed 30m ago",
    ]
    before, after = (text for _, text in channel.sent)
    for text in (before, after):
        assert "classification not confirmed" in text.lower()
        assert "not a confirmed legal deadline" in text
        assert "overdue" not in text.lower()
        assert f"/incidents/{unconfirmed_id}" in text
    kinds = [e.payload["kind"] for e in reminder_events(db)]
    assert kinds == ["signoff_due_soon", "signoff_passed"]


def test_lead_time_is_configurable(db, unconfirmed_id):
    channel = FakeChannel()
    send(db, [channel], MARK - timedelta(hours=3), reminder_signoff_lead_minutes=60)
    send(db, [channel], MARK - timedelta(minutes=50), reminder_signoff_lead_minutes=60)
    kinds = [e.payload["kind"] for e in reminder_events(db)]
    assert kinds == ["signoff_halfway", "signoff_due_soon"]  # 3 hours to go is not yet "due soon"


def test_confirmed_incidents_get_deadline_reminders_instead(app_client, db, unconfirmed_id):
    from app.models import Incident

    run = db.get(Incident, unconfirmed_id).classification_runs[-1]
    resp = app_client.post(
        f"/api/incidents/{unconfirmed_id}/classify/confirm",
        json={"classification_run_id": run.id},
        headers=bearer(app_client, "compliance"),
    )
    assert resp.status_code == 200, resp.text
    channel = FakeChannel()
    send(db, [channel], MARK + timedelta(minutes=30))
    assert not any("classification not confirmed" in s for s, _ in channel.sent)


def test_with_gdpr_alone_it_counts_down_to_the_72_hours(app_client, db, unconfirmed_id):
    from app.models import Incident

    admin = bearer(app_client, "admin")
    resp = app_client.patch("/api/config", json={"entity_type": "other", "regimes": ["gdpr"]}, headers=admin)
    assert resp.status_code == 200, resp.text
    due = db.get(Incident, unconfirmed_id).awareness_at + timedelta(hours=72)
    channel = FakeChannel()
    assert send(db, [channel], MARK + timedelta(minutes=30)) == []
    send(db, [channel], due - timedelta(hours=3))
    assert [s for s, _ in channel.sent] == [
        "Corvin: classification not confirmed, provisional deadline in 3h"
    ]
    assert "GDPR supervisory authority notification" in channel.sent[0][1]


def test_unclassified_incident_also_counts_as_not_confirmed(app_client, db):
    incident_id = post_webhook(app_client)["id"]  # no classification run at all
    channel = FakeChannel()
    send(db, [channel], MARK - timedelta(hours=1))
    assert [s for s, _ in channel.sent] == [
        "Corvin: classification not confirmed, provisional deadline in 1h"
    ]
    assert f"/incidents/{incident_id}" in channel.sent[0][1]


def _without_awareness(client) -> str:
    """Only a manual incident can lack an awareness time: an alert's starts
    at its receipt (brief item H2)."""
    resp = client.post(
        "/api/incidents",
        json={"title": "Entered by hand", "detected_at": DEMO_WEBHOOK_PAYLOAD["detected_at"], "facts": {}},
        headers=bearer(client, "analyst"),
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


def test_open_incident_without_awareness_time_is_reminded_once(app_client, db):
    incident_id = _without_awareness(app_client)
    channel = FakeChannel()
    send(db, [channel], MARK)
    send(db, [channel], MARK + timedelta(days=1))
    assert [s for s, _ in channel.sent] == [f"Corvin: incident #{incident_id[:8]} has no awareness time"]
    assert "no deadline clocks" in channel.sent[0][1]

    app_client.post(
        f"/api/incidents/{incident_id}/close",
        json={"root_cause": "software_fault"},
        headers=bearer(app_client, "compliance"),
    )
    closed_too = _without_awareness(app_client)
    app_client.post(
        f"/api/incidents/{closed_too}/close",
        json={"root_cause": "software_fault"},
        headers=bearer(app_client, "compliance"),
    )
    later = FakeChannel()
    send(db, [later], MARK + timedelta(days=2))
    assert later.sent == []


def test_title_stays_out_unless_allowed(db, unconfirmed_id):
    channel = FakeChannel()
    send(db, [channel], MARK - timedelta(hours=1))
    assert DEMO_WEBHOOK_PAYLOAD["title"] not in channel.sent[0][1]


def test_settings_page_explains_signoff_reminders(app_client, monkeypatch):
    from conftest import PASSWORD, USERS, reset_runtime_caches

    monkeypatch.setenv("REMINDER_WEBHOOK_URL", "https://hooks.example.eu/x")
    reset_runtime_caches()
    app_client.post("/login", data={"username": USERS["admin"][0], "password": PASSWORD})
    page = app_client.get("/settings").text
    assert "classification is not confirmed" in page and "240 minutes before" in page
    assert "12 hours before" in page
