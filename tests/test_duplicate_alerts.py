"""The same alert delivered twice is one incident.

A webhook delivery whose source_system and source_reference match an
existing incident returns that incident instead of creating a second one.
The repeat is logged on the incident's audit trail and changes none of its
facts. This holds under concurrent deliveries. An alert without a
reference cannot be matched, so it always creates a new incident.
"""

import threading
from datetime import UTC, datetime

from conftest import DEMO_WEBHOOK_PAYLOAD, bearer, readable, send_webhook
from sqlalchemy import func, select

from app.models import AuditEvent, Incident


def _post(client, **changes):
    return send_webhook(client, {**DEMO_WEBHOOK_PAYLOAD, **changes})


def _count_incidents():
    from app.database import get_session_factory

    with get_session_factory()() as session:
        return session.scalar(select(func.count()).select_from(Incident))


def test_repeat_delivery_returns_the_existing_incident_unchanged(app_client):
    first = _post(app_client)
    assert first.status_code == 201 and first.json()["repeat_delivery"] is False
    changed_facts = {**DEMO_WEBHOOK_PAYLOAD["facts"], "affected_clients_pct": 90, "downtime_minutes": 600}
    again = _post(app_client, title="Renamed by the sender", facts=changed_facts)

    assert again.status_code == 200
    body = again.json()
    assert body["id"] == first.json()["id"] and body["repeat_delivery"] is True
    assert body["title"] == DEMO_WEBHOOK_PAYLOAD["title"]
    assert body["facts"]["affected_clients_pct"] == 12 and body["facts"]["downtime_minutes"] == 45
    assert _count_incidents() == 1

    trail = app_client.get(
        f"/api/incidents/{body['id']}/audit", headers=bearer(app_client, "compliance")
    ).json()
    [repeat] = [e for e in readable(trail["events"]) if e["event_type"] == "incident.repeat_delivery"]
    assert repeat["payload"]["source_reference"] == "PS-0001"
    assert sorted(repeat["payload"]["differing_facts"]) == ["affected_clients_pct", "downtime_minutes"]
    assert len(repeat["payload"]["payload_sha256"]) == 64
    assert "facts were not changed" in repeat["summary"]


def test_same_reference_from_another_system_is_a_different_incident(app_client):
    a = _post(app_client).json()
    b = _post(app_client, source_system="wazuh").json()
    assert a["id"] != b["id"] and not b["repeat_delivery"]


def test_alerts_without_a_reference_always_create_a_new_incident(app_client):
    ids = {_post(app_client, source_reference=None).json()["id"] for _ in range(2)}
    ids |= {_post(app_client, source_reference="  ").json()["id"] for _ in range(2)}
    assert len(ids) == 4 and _count_incidents() == 4


def test_reference_is_matched_after_trimming_spaces(app_client):
    a = _post(app_client, source_reference="PS-7").json()
    b = _post(app_client, source_reference=" PS-7 ").json()
    assert a["id"] == b["id"] and b["repeat_delivery"]


def test_a_lost_race_returns_the_winner(app_env, monkeypatch):
    """The insert that loses on the unique key falls back to the incident
    the other request created, as a repeat."""
    from app.database import Base, get_engine, get_session_factory
    from app.services import incident_service

    Base.metadata.create_all(get_engine())
    kwargs = {
        "title": "Alert",
        "source_system": "siem",
        "source_reference": "A-1",
        "raw_payload": {},
        "facts": {},
        "received_at": datetime.now(UTC),
    }
    with get_session_factory()() as session:
        winner, created = incident_service.receive_webhook_incident(session, **kwargs)
        winner_id = winner.id
        assert created

    real_lookup = incident_service._find_by_source_key
    calls = []

    def stale_lookup(db, key):
        calls.append(key)
        return None if len(calls) == 1 else real_lookup(db, key)  # first look misses the winner

    monkeypatch.setattr(incident_service, "_find_by_source_key", stale_lookup)
    with get_session_factory()() as session:
        loser, created = incident_service.receive_webhook_incident(session, **kwargs)
        assert not created and loser.id == winner_id and len(calls) == 2


def test_concurrent_deliveries_create_one_incident(app_client):
    from app.database import get_session_factory
    from app.services import incident_service

    barrier = threading.Barrier(6)
    results, errors = [], []

    def deliver():
        session = get_session_factory()()
        try:
            barrier.wait()
            incident, created = incident_service.receive_webhook_incident(
                session,
                title="Same alert",
                source_system="siem",
                source_reference="RACE-1",
                raw_payload={"n": 1},
                facts={},
                received_at=datetime.now(UTC),
            )
            results.append((incident.id, created))
        except Exception as exc:  # noqa: BLE001 - collected and asserted below
            errors.append(exc)
        finally:
            session.close()

    threads = [threading.Thread(target=deliver) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert len({incident_id for incident_id, _ in results}) == 1
    assert sum(created for _, created in results) == 1
    with get_session_factory()() as session:
        repeats = session.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(AuditEvent.event_type == "incident.repeat_delivery")
        )
    assert repeats == 5
