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
    assert "Provisional deadlines" in page and "GDPR supervisory authority notification" in page
    assert "left GDPR undecided" in page
    assert "Risk to the people affected" in page.split("Facts that could change the outcome")[1][:200]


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


def _due(now):
    """What a reminder run at `now` would send: (kind, subject, text)."""
    from app.config import get_settings
    from app.database import get_session_factory
    from app.services import reminder_service

    with get_session_factory()() as db:
        return [
            (r.kind, *reminder_service.compose(r, now=now, tz_name="UTC", settings=get_settings()))
            for r in reminder_service.find_due_reminders(db, now)
        ]


def test_an_undecided_regime_is_reminded_about_until_its_deadline_passes(client):
    """Once a classification was confirmed only its statutory deadlines were
    reminded about, so this one could pass without a word."""
    _, aware = _confirmed(client, {**NOT_MAJOR, "personal_data_involved": True})
    assert _due(aware + timedelta(hours=59)) == []
    for hours, kind, when in (
        (61, "signoff_halfway", "in 11h"),
        (69, "signoff_due_soon", "in 3h"),
        (73, "signoff_passed", "passed 1h ago"),
    ):
        [(found, subject, text)] = _due(aware + timedelta(hours=hours))
        assert found == kind and subject == f"Corvin: GDPR undecided, provisional deadline {when}"
        assert "left GDPR undecided" in text and "supervisory authority notification" in text
        assert "not confirmed for" not in text and "overdue" not in text


def test_every_undecided_regime_gets_its_own_reminder(client):
    """The first one passing must not hide the next."""
    _, aware = _confirmed(client, {"critical_services_affected": True, "personal_data_involved": True})
    [(kind, subject, _)] = _due(aware + timedelta(hours=21))
    assert (kind, subject) == ("signoff_due_soon", "Corvin: DORA undecided, provisional deadline in 3h")
    assert [(kind, subject) for kind, subject, _ in _due(aware + timedelta(hours=69))] == [
        ("signoff_passed", "Corvin: DORA undecided, provisional deadline passed 1d 21h ago"),
        ("signoff_due_soon", "Corvin: GDPR undecided, provisional deadline in 3h"),
    ]


def test_an_undecided_regime_is_reminded_about_beside_the_statutory_deadlines(client):
    _, aware = _confirmed(client, {**MAJOR, "personal_data_involved": True})
    kinds = [kind for kind, _, _ in _due(aware + timedelta(hours=73))]
    assert "overdue" in kinds and "signoff_passed" in kinds


def test_a_regime_waiting_for_a_second_person_is_reminded_about_too(client):
    incident_id, aware = _confirmed(
        client, {**NOT_MAJOR, "affected_clients_pct": 50, "personal_data_involved": False}
    )
    body = client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "analyst")).json()
    assert [a["kind"] for a in body["approvals"] if a["status"] == "pending"] == ["not_reportable"]
    [subject, text] = next(
        (s, t) for kind, s, t in _due(aware + timedelta(hours=21)) if kind == "signoff_due_soon"
    )
    assert subject == "Corvin: DORA decision not checked, provisional deadline in 3h"
    assert "a second person has not checked it yet, or disagreed" in text
    approve_checks(client, incident_id)
    assert not [kind for kind, _, _ in _due(aware + timedelta(hours=21)) if kind.startswith("signoff")]


def test_the_dashboard_shows_an_earlier_provisional_deadline_first(client):
    """It used to show only the later statutory one, and sorted by it."""
    _confirmed(client, {**MAJOR, "personal_data_involved": True}, hours_ago=60)
    from app.database import get_session_factory
    from app.models import Incident
    from app.services import clock_service, dashboard_service, incident_service

    now = datetime.now(UTC)
    with get_session_factory()() as db:
        incident = db.query(Incident).one()
        row = dashboard_service.build_row(incident, now)
        assert row.nearest.framework == "dora" and row.provisional.framework == "gdpr"
        # Within hours the statutory deadline is the nearer one; once the
        # DORA notification is sent, the next is days away.
        assert not row.provisional_first
        later = row.nearest.deadline.due_at
        met = clock_service.compute_incident_clocks(incident, incident_service.latest_confirmed_run(incident))
        next_one = clock_service.outstanding_deadlines(incident, met)[1]
        assert next_one.deadline.due_at > row.provisional.deadline.due_at > later
        from dataclasses import replace

        row = replace(row, nearest=next_one)
        assert row.provisional_first
        assert dashboard_service.urgency_key(row) == (1, row.provisional.deadline.due_at.timestamp())
        overdue = replace(row, nearest=next_one, is_overdue=True)
        assert not overdue.provisional_first  # an overdue legal deadline stays on top
        assert dashboard_service.urgency_key(overdue)[0] == 0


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
