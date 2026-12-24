"""One request waiting for another must never stop everybody else.

A change to an incident waits for its row until the request before it is done
(app/services/incident_lock.py). That wait must happen in a worker thread. On
the event loop it stops every other request, and it can last for ever: the
request that holds the row may need the event loop to finish.
"""

from __future__ import annotations

import inspect
import threading
import time

import pytest
from conftest import (
    ON_POSTGRES,
    PASSWORD,
    USERS,
    approve_checks,
    bearer,
    classify_and_confirm,
    owner_engine,
    post_webhook,
    ready_to_send,
    send_draft,
)
from sqlalchemy import text
from test_permissions import _all_routes

needs_postgres = pytest.mark.skipif(not ON_POSTGRES, reason="only Postgres locks single rows")

# Async routes that may ask for a database session, and why.
ASYNC = {("POST", "/webhook/incidents"): "reads the body in pieces, then works in a thread"}


def _uses_the_database(dependant) -> bool:
    from app.database import get_db

    return any(dep.call is get_db or _uses_the_database(dep) for dep in dependant.dependencies)


def test_no_route_does_database_work_on_the_event_loop():
    blocking = {
        (method, path)
        for method, path, route in _all_routes()
        if inspect.iscoroutinefunction(route.endpoint) and _uses_the_database(route.dependant)
    }
    assert blocking == set(ASYNC)


def _draft(client) -> tuple[str, str]:
    compliance = bearer(client, "compliance")
    incident_id = post_webhook(client)["id"]
    classify_and_confirm(client, incident_id, compliance)
    made = client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "dora", "stage": "dora_initial"},
        headers=compliance,
    )
    return incident_id, made.json()["id"]


def test_a_file_that_is_too_large_is_refused_before_it_is_read(app_client, monkeypatch):
    """The upload is no longer read piece by piece, so its size is looked at first."""
    from app.api import routes_dashboard

    incident_id, draft_id = _draft(app_client)
    ready_to_send(app_client, incident_id, draft_id, bearer(app_client, "compliance"))
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    monkeypatch.setattr(routes_dashboard, "_MAX_UPLOAD_BYTES", 10)
    page = f"/incidents/{incident_id}/drafts/{draft_id}/submitted"
    sent = app_client.post(
        page,
        data={"sent_file": "upload"},
        files={"sent_upload": ("report.pdf", b"eleven byte", "application/pdf")},
        follow_redirects=False,
    )
    assert "larger%20than%2050%20MB" in sent.headers["location"]


@needs_postgres
@pytest.mark.parametrize("path", ["submitted", "authority-answer"])
def test_others_can_work_while_a_page_waits_for_the_incident(app_client, path):
    incident_id, draft_id = _draft(app_client)
    send_draft(app_client, incident_id, draft_id, bearer(app_client, "compliance"))
    approve_checks(app_client, incident_id)
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    answers = []
    page = f"/incidents/{incident_id}/drafts/{draft_id}/{path}"
    form = {"outcome": "accepted", "sent_file": "ab" * 32}

    def submit():
        answers.append(app_client.post(page, data=form, follow_redirects=False).status_code)

    with owner_engine().connect() as other:
        other.execute(
            text("UPDATE incidents SET created_at = created_at WHERE id = :id"), {"id": incident_id}
        )
        waiting = threading.Thread(target=submit)
        waiting.start()
        time.sleep(0.5)
        assert not answers, "the page did not wait for the incident"
        health = []
        asked = threading.Thread(target=lambda: health.append(app_client.get("/healthz").status_code))
        asked.start()
        asked.join(3)
        answered = list(health)
        other.rollback()
    waiting.join(10)
    asked.join(10)
    assert answered == [200], "everybody waited for one incident"
    assert answers == [303]


@needs_postgres
def test_a_lock_nobody_releases_ends_in_a_message_not_in_a_hang(app_client, monkeypatch):
    from app import database

    monkeypatch.setattr(database, "LOCK_TIMEOUT", "300ms")
    database.get_engine().dispose()  # the next connection is new and takes the setting
    incident_id = post_webhook(app_client)["id"]
    analyst = bearer(app_client, "analyst")
    with owner_engine().connect() as other:
        other.execute(
            text("UPDATE incidents SET created_at = created_at WHERE id = :id"), {"id": incident_id}
        )
        refused = app_client.post(f"/api/incidents/{incident_id}/classify", headers=analyst)
        other.rollback()
    assert refused.status_code == 503 and "try again" in refused.json()["detail"]
    assert app_client.post(f"/api/incidents/{incident_id}/classify", headers=analyst).status_code == 200
