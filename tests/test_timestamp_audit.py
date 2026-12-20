"""Changing when an incident was detected or when the entity became aware
of it moves the statutory deadlines, so every such change is in the audit
trail with the old and new value."""

from datetime import UTC, datetime

from conftest import bearer, readable
from sqlalchemy import select
from test_services_db import _setup

from app.models import AuditEvent
from app.services import incident_service

NEW_AWARENESS = datetime(2026, 2, 1, 14, 0, tzinfo=UTC)
NEW_DETECTED = datetime(2026, 2, 1, 7, 30, tzinfo=UTC)


def timestamp_events(db):
    return db.scalars(
        select(AuditEvent)
        .where(AuditEvent.event_type == "incident.timestamps_changed")
        .order_by(AuditEvent.seq)
    ).all()


def test_awareness_and_detection_changes_are_logged_with_old_and_new_values(db_session):
    user, _, incident, _ = _setup(db_session)  # aware 2026-02-01 08:00 UTC, detection unknown
    incident_service.update_facts(
        db_session,
        incident,
        facts=incident.facts,
        detected_at=NEW_DETECTED,
        awareness_at=NEW_AWARENESS,
        actor=user,
    )
    [event] = timestamp_events(db_session)
    assert event.payload["awareness_at"] == {
        "from": "2026-02-01T08:00:00+00:00",
        "to": NEW_AWARENESS.isoformat(),
    }
    assert event.payload["detected_at"] == {"from": None, "to": NEW_DETECTED.isoformat()}
    assert event.actor_id == user.id and event.incident_id == incident.id
    assert "awareness" in event.summary.lower() and "deadline" in event.summary.lower()


def test_only_the_timestamp_that_changed_is_logged(db_session):
    user, _, incident, _ = _setup(db_session)
    incident_service.update_facts(
        db_session, incident, facts=incident.facts, awareness_at=NEW_AWARENESS, actor=user
    )
    [event] = timestamp_events(db_session)
    assert set(event.payload) == {"awareness_at"}


def test_saving_the_same_timestamps_logs_nothing(db_session):
    user, _, incident, _ = _setup(db_session)
    incident_service.update_facts(
        db_session, incident, facts=incident.facts, awareness_at=incident.awareness_at, actor=user
    )
    assert timestamp_events(db_session) == []


def test_timestamp_change_through_the_api_is_audited(app_client):
    analyst = bearer(app_client, "analyst")
    incident = app_client.post(
        "/api/incidents",
        json={"title": "Outage", "awareness_at": "2026-04-01T02:30:00Z", "facts": {}},
        headers=analyst,
    ).json()
    resp = app_client.patch(
        f"/api/incidents/{incident['id']}/facts",
        json={"facts": {}, "awareness_at": "2026-04-01T06:00:00Z", "detected_at": "2026-04-01T01:00:00Z"},
        headers=analyst,
    )
    assert resp.status_code == 200
    audit = app_client.get(f"/api/incidents/{incident['id']}/audit", headers=analyst).json()
    [change] = [e for e in readable(audit["events"]) if e["event_type"] == "incident.timestamps_changed"]
    assert change["payload"]["awareness_at"] == {
        "from": "2026-04-01T02:30:00+00:00",
        "to": "2026-04-01T06:00:00+00:00",
    }
    assert change["payload"]["detected_at"]["to"] == "2026-04-01T01:00:00+00:00"
