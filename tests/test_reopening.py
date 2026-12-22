"""A closed incident stays as it was closed until someone reopens it.

Its facts, times, classification and profile are refused on every path. A
compliance user or an admin reopens it with a written reason, on the record.
Deadlines that were open when it was closed keep running throughout.
"""

from __future__ import annotations

from urllib.parse import unquote

import pytest
from conftest import DEMO_WEBHOOK_PAYLOAD, bearer, post_webhook
from test_closure import CAUSE, EXCEPTION, NOTHING_REPORTABLE, _close_api, _confirmed, _incident, _login

from app.audit.service import verify_full_trail
from app.models import AuditEvent

REASON = "The supplier's report of 3 March shows customer data was copied after all."
MATERIAL = {**NOTHING_REPORTABLE, "personal_data_involved": True}


@pytest.fixture
def app_db(app_client):
    from app.database import get_session_factory

    with get_session_factory()() as db:
        yield db


def _events(db, incident_id: str, event_type: str | None = None) -> list[AuditEvent]:
    db.expire_all()
    rows = db.query(AuditEvent).filter_by(incident_id=incident_id).order_by(AuditEvent.seq).all()
    return [e for e in rows if event_type in (None, e.event_type)]


def _closed(client, *, with_exception: bool = False) -> str:
    incident_id = _confirmed(client, None if with_exception else NOTHING_REPORTABLE)
    resp = _close_api(client, incident_id, "compliance", EXCEPTION if with_exception else CAUSE)
    assert resp.json()["status"] == "closed", resp.text
    return incident_id


def _reopen(client, incident_id, role="compliance", reason=REASON):
    return client.post(
        f"/api/incidents/{incident_id}/reopen", json={"reason": reason}, headers=bearer(client, role)
    )


def _changes(client, incident_id) -> dict:
    """Every way to change what a closed incident says, as (method, path, body)."""
    run_id = _incident(client, incident_id)["latest_classification"]["id"]
    return {
        "facts": ("patch", "facts", {"facts": MATERIAL}),
        "awareness": ("post", "awareness", {}),
        "classify": ("post", "classify", None),
        "confirm": ("post", "classify/confirm", {"classification_run_id": run_id}),
        "profile": (
            "post",
            "profile",
            {
                "entity_type": "credit_institution",
                "regimes": ["dora"],
                "member_state": "FI",
                "reason": REASON,
            },
        ),
    }


@pytest.mark.parametrize("change", ["facts", "awareness", "classify", "confirm", "profile"])
def test_a_closed_incident_refuses_changes(app_client, app_db, change):
    incident_id = _closed(app_client)
    before, events = _incident(app_client, incident_id), len(_events(app_db, incident_id))
    method, path, body = _changes(app_client, incident_id)[change]
    # An admin may do all of these on an open incident.
    resp = getattr(app_client, method)(
        f"/api/incidents/{incident_id}/{path}", json=body, headers=bearer(app_client, "admin")
    )
    assert resp.status_code == 409, resp.text
    assert "is closed" in resp.json()["detail"] and "reopen" in resp.json()["detail"]
    assert _incident(app_client, incident_id) == before
    assert len(_events(app_db, incident_id)) == events


def test_the_dashboard_refuses_them_too_and_says_what_to_do(app_client):
    incident_id = _closed(app_client)
    _login(app_client, "admin")
    run_id = _incident(app_client, incident_id)["latest_classification"]["id"]
    _login(app_client, "admin")
    for path, form in [
        ("facts", {"severe_operational_disruption": "true"}),
        ("awareness", {}),
        ("classify", {}),
        ("confirm", {"run_id": run_id}),
        ("profile", {"entity_type": "credit_institution", "member_state": "FI", "reason": REASON}),
    ]:
        resp = app_client.post(f"/incidents/{incident_id}/{path}", data=form, follow_redirects=False)
        assert resp.status_code == 303, path
        where = unquote(resp.headers["location"])
        assert where.startswith(f"/incidents/{incident_id}?err=") and "is closed" in where, path
        assert where.endswith("#closing"), path
    assert _incident(app_client, incident_id)["status"] == "closed"


@pytest.mark.parametrize("role", ["compliance", "admin"])
def test_compliance_or_an_admin_reopens_it_with_a_reason(app_client, app_db, role):
    incident_id = _closed(app_client)
    was = _incident(app_client, incident_id)
    resp = _reopen(app_client, incident_id, role)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "confirmed"
    assert body["closed_at"] is None and body["closed_by"] is None

    (event,) = _events(app_db, incident_id, "incident.reopened")
    assert event.payload["reason"] == REASON
    assert event.payload["before"]["closed_at"] == was["closed_at"]
    assert REASON in event.summary and event.actor_label in event.summary
    assert len(_events(app_db, incident_id, "incident.closed")) == 1  # the closing stays on the record
    assert verify_full_trail(app_db).ok

    # Now it takes changes again, and a new fact opens a review as before.
    resp = app_client.patch(
        f"/api/incidents/{incident_id}/facts",
        json={"facts": MATERIAL},
        headers=bearer(app_client, "analyst"),
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["review"] is not None


def test_an_analyst_cannot_reopen(app_client, app_db):
    incident_id = _closed(app_client)
    resp = _reopen(app_client, incident_id, "analyst")
    assert resp.status_code == 403
    assert resp.json()["detail"] == "Only compliance and admin users can reopen a closed incident"
    assert _incident(app_client, incident_id)["status"] == "closed"
    assert _events(app_db, incident_id, "incident.reopened") == []


@pytest.mark.parametrize("reason", ["", "   too short   "])
def test_reopening_needs_a_written_reason(app_client, reason):
    incident_id = _closed(app_client)
    resp = _reopen(app_client, incident_id, reason=reason)
    assert resp.status_code == 422 and "at least 20 characters" in resp.text
    assert _incident(app_client, incident_id)["status"] == "closed"


def test_an_open_incident_cannot_be_reopened(app_client, app_db):
    """Nor twice: the second click records nothing."""
    incident_id = _closed(app_client)
    assert _reopen(app_client, incident_id).status_code == 200
    resp = _reopen(app_client, incident_id)
    assert resp.status_code == 409 and "not closed" in resp.json()["detail"]
    assert len(_events(app_db, incident_id, "incident.reopened")) == 1


def test_open_deadlines_keep_running_throughout(app_client):
    """Closed with an exception and reopened, the deadlines never move."""
    incident_id = _confirmed(app_client)
    running = _incident(app_client, incident_id)["clocks"]
    assert running
    assert _close_api(app_client, incident_id, "compliance", EXCEPTION).status_code == 200
    assert _incident(app_client, incident_id)["clocks"] == running
    body = _reopen(app_client, incident_id).json()
    assert body["clocks"] == running
    assert body["closure_exception"] is None and body["closure_justification"] is None
    # It is an ordinary open incident again: closing it needs a reason once more.
    assert _close_api(app_client, incident_id, "compliance", CAUSE).status_code == 409


def test_an_undecided_incident_reopens_undecided(app_client):
    """Closed before anyone confirmed a classification, it gets back the
    status it had, and its provisional deadlines with it."""
    incident_id = post_webhook(app_client, DEMO_WEBHOOK_PAYLOAD)["id"]
    before = _incident(app_client, incident_id)
    assert before["status"] == "new" and before["provisional"]["deadlines"]
    assert _close_api(app_client, incident_id, "analyst", CAUSE).json()["status"] == "closed"
    body = _reopen(app_client, incident_id).json()
    assert body["status"] == "new"
    assert body["provisional"]["deadlines"] == before["provisional"]["deadlines"]


def test_reopening_ends_a_waiting_erasure(app_client, app_db):
    """Only a closed incident can be erased, so the check lapses with it."""
    incident_id = _closed(app_client)
    asked = app_client.post(
        f"/api/incidents/{incident_id}/erasure",
        json={"basis": "entered_by_mistake", "note": "A test alert that was never an incident."},
        headers=bearer(app_client, "compliance"),
    )
    assert asked.status_code == 202, asked.text
    check = asked.json()["approvals"][0]
    assert _reopen(app_client, incident_id).status_code == 200
    resp = app_client.post(
        f"/api/approvals/{check['id']}/approve", json={}, headers=bearer(app_client, "admin")
    )
    assert resp.status_code == 409, resp.text
    assert _incident(app_client, incident_id)["erased_at"] is None
    (lapsed,) = _events(app_db, incident_id, "approval.lapsed")
    assert "the incident was reopened" in lapsed.summary


def test_the_page_of_a_closed_incident(app_client):
    """No forms that would be refused; a way to reopen for those who may,
    and who to ask for everyone else."""
    incident_id = _closed(app_client)
    refused = [
        f'action="/incidents/{incident_id}/{p}"'
        for p in ("facts", "awareness", "classify", "confirm", "profile")
    ]
    form = f'action="/incidents/{incident_id}/reopen"'

    _login(app_client, "analyst")
    page = app_client.get(f"/incidents/{incident_id}").text
    assert not [f for f in refused if f in page]
    assert form not in page and "A compliance or admin user can reopen it" in page

    _login(app_client, "compliance")
    page = app_client.get(f"/incidents/{incident_id}").text
    assert not [f for f in refused if f in page]
    assert form in page
    resp = app_client.post(f"/incidents/{incident_id}/reopen", data={"reason": "no"}, follow_redirects=False)
    assert "at least 20 characters" in unquote(resp.headers["location"])
    resp = app_client.post(
        f"/incidents/{incident_id}/reopen", data={"reason": REASON}, follow_redirects=False
    )
    assert resp.status_code == 303 and "Incident reopened" in unquote(resp.headers["location"])

    page = app_client.get(f"/incidents/{incident_id}").text
    assert form not in page and f'action="/incidents/{incident_id}/facts"' in page
