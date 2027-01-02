"""Only the newest classification run, made under today's settings, can be
confirmed. Confirming an older one would freeze settings that no longer
hold, or be recorded without counting: the newest confirmed run governs."""

from datetime import UTC, datetime, timedelta

import pytest
from conftest import PASSWORD, USERS, bearer

MAJOR = {"critical_services_affected": True, "malicious_unauthorised_access": True}


@pytest.fixture
def client(app_client):
    _regimes(app_client, ["dora"])
    return app_client


def _regimes(client, regimes):
    resp = client.put(
        "/api/config",
        headers=bearer(client, "admin"),
        json={"entity_type": "credit_institution", "member_state": "FI", "regimes": regimes},
    )
    assert resp.status_code == 200, resp.text


def _incident(client, facts):
    aware = datetime.now(UTC) - timedelta(hours=2)
    body = {"title": "Outdated", "awareness_at": aware.isoformat(), "facts": facts}
    return client.post("/api/incidents", headers=bearer(client, "analyst"), json=body).json()["id"]


def _run(client, incident_id):
    resp = client.post(f"/api/incidents/{incident_id}/classify", headers=bearer(client, "compliance"))
    assert resp.status_code == 200, resp.text
    return resp.json()["latest_classification"]["id"]


def _confirm(client, incident_id, run_id):
    return client.post(
        f"/api/incidents/{incident_id}/classify/confirm",
        headers=bearer(client, "compliance"),
        json={"classification_run_id": run_id},
    )


def _get(client, incident_id):
    return client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "analyst")).json()


def test_a_run_from_before_a_settings_change_is_not_confirmed(client):
    """Its settings would be frozen on the incident, and the regime added
    since would disappear from it without anyone deciding that."""
    incident_id = _incident(client, {**MAJOR, "personal_data_involved": True})
    old = _run(client, incident_id)
    _regimes(client, ["dora", "gdpr"])

    resp = _confirm(client, incident_id, old)
    assert (
        resp.status_code == 409 and "Settings changed since this classification run" in resp.json()["detail"]
    )
    assert "gdpr" in {d["framework"] for d in _get(client, incident_id)["provisional"]["deadlines"]}

    client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    page = " ".join(client.get(f"/incidents/{incident_id}").text.split())
    assert "Settings changed since this run" in page
    button = page[: page.index("Confirm this classification as ")].rsplit("<button", 1)[1]
    assert "disabled" in button
    assert "Settings changed: re-run classification" in client.get("/dashboard").text

    assert _confirm(client, incident_id, _run(client, incident_id)).status_code == 200
    assert "Settings changed" not in client.get(f"/incidents/{incident_id}").text


def test_settings_changed_after_the_confirmation_do_not_matter(client):
    """The incident keeps the settings it was confirmed under."""
    incident_id = _incident(client, MAJOR)
    assert _confirm(client, incident_id, _run(client, incident_id)).status_code == 200
    _regimes(client, ["dora", "gdpr"])
    assert _confirm(client, incident_id, _run(client, incident_id)).status_code == 200


def test_an_older_run_is_not_confirmed_once_there_is_a_newer_one(client):
    """The trail said the older one was confirmed, but the newer confirmed
    run went on governing the deadlines."""
    incident_id = _incident(client, MAJOR)
    first = _run(client, incident_id)
    second = _run(client, incident_id)
    resp = _confirm(client, incident_id, first)
    assert resp.status_code == 409 and "There is a newer classification run" in resp.json()["detail"]
    assert _confirm(client, incident_id, second).status_code == 200
    assert _confirm(client, incident_id, second).status_code == 200  # a double click stays harmless


def test_the_old_decision_is_not_confirmed_again_beside_a_newer_run(client):
    incident_id = _incident(client, MAJOR)
    first = _run(client, incident_id)
    assert _confirm(client, incident_id, first).status_code == 200
    clocks = _get(client, incident_id)["clocks"]
    second = _run(client, incident_id)
    assert _confirm(client, incident_id, first).status_code == 409
    assert _get(client, incident_id)["clocks"] == clocks  # the decision stands meanwhile
    assert _confirm(client, incident_id, second).status_code == 200
