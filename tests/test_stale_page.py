"""Two people with the same page open. Saving a form that was opened before
someone else's change must not silently undo that change, and approving a
text covers only the text the approver had on the page."""

from __future__ import annotations

import re
from urllib.parse import unquote

import pytest
from conftest import PASSWORD, USERS, bearer, classify_and_confirm, filled, post_webhook
from sqlalchemy import select

from app.models import AuditEvent


def _login(client, role):
    client.cookies.clear()
    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})


def _form(page: str, action: str) -> dict[str, str]:
    """The fields of one form on the page, as a browser would send them back."""
    body = re.search(rf'<form method="post" action="{re.escape(action)}".*?</form>', page, re.S).group(0)
    fields = {}
    for tag in re.findall(r"<input[^>]*>", body):
        name, value = re.search(r'name="([^"]*)"', tag), re.search(r'value="([^"]*)"', tag)
        if name and 'type="checkbox"' not in tag and 'type="radio"' not in tag:
            fields[name.group(1)] = value.group(1) if value else ""
    for name, options in re.findall(r'<select[^>]*name="([^"]*)"[^>]*>(.*?)</select>', body, re.S):
        chosen = re.search(r'<option value="([^"]*)"[^>]*selected', options)
        fields[name] = chosen.group(1) if chosen else re.search(r'<option value="([^"]*)"', options).group(1)
    return fields


def _post(client, url, data) -> str:
    answer = client.post(url, data=data, follow_redirects=False)
    assert answer.status_code == 303, answer.text
    return unquote(answer.headers["location"])


@pytest.fixture
def incident(app_client):
    incident_id = post_webhook(app_client)["id"]
    _login(app_client, "compliance")
    return incident_id


def _facts(client, incident_id):
    return client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "analyst")).json()["facts"]


def test_saving_facts_from_an_old_page_does_not_undo_a_newer_change(app_client, incident):
    url = f"/incidents/{incident}/facts"
    old_page = _form(app_client.get(f"/incidents/{incident}").text, url)
    newer = {**old_page, "affected_clients_pct": "44"}
    assert "msg=" in _post(app_client, url, newer)

    refused = _post(app_client, url, {**old_page, "downtime_minutes": "999"})
    assert "Nothing saved" in refused and "someone else" in refused, refused
    assert _facts(app_client, incident)["affected_clients_pct"] == 44
    assert _facts(app_client, incident)["downtime_minutes"] != 999

    # A double click sent the same thing twice: it was saved, so no error.
    assert "msg=" in _post(app_client, url, newer)
    # The page as it is now can be saved.
    current = _form(app_client.get(f"/incidents/{incident}").text, url)
    assert "msg=" in _post(app_client, url, {**current, "downtime_minutes": "999"})
    assert _facts(app_client, incident)["affected_clients_pct"] == 44


@pytest.fixture
def draft(app_client, incident):
    headers = bearer(app_client, "compliance")
    classify_and_confirm(app_client, incident, headers)
    made = app_client.post(
        f"/api/incidents/{incident}/drafts",
        json={"framework": "dora", "stage": "dora_initial"},
        headers=headers,
    ).json()
    app_client.patch(
        f"/api/incidents/{incident}/drafts/{made['id']}",
        json={"content": filled(made["content"])},
        headers=headers,
    )
    _login(app_client, "compliance")
    return f"/incidents/{incident}/drafts/{made['id']}"


def test_saving_a_draft_from_an_old_page_does_not_undo_a_newer_text(app_client, incident, draft):
    old_page = _form(app_client.get(f"/incidents/{incident}").text, f"{draft}/edit")
    newer = {**old_page, "content": "The newer text."}
    assert "msg=" in _post(app_client, f"{draft}/edit", newer)
    refused = _post(app_client, f"{draft}/edit", {**old_page, "content": "The older page's text."})
    assert "Nothing saved" in refused and "someone else" in refused, refused
    assert "msg=" in _post(app_client, f"{draft}/edit", newer)  # a double click
    text = app_client.get(f"/api{draft}", headers=bearer(app_client, "analyst"))
    page = app_client.get(f"/incidents/{incident}").text
    assert "The newer text." in page and "The older page" not in page, text


def test_approving_covers_only_the_text_that_was_on_the_page(app_client, incident, draft):
    from app.database import get_session_factory

    old_page = _form(app_client.get(f"/incidents/{incident}").text, f"{draft}/approve")
    edit = _form(app_client.get(f"/incidents/{incident}").text, f"{draft}/edit")
    _post(app_client, f"{draft}/edit", {**edit, "content": "Changed by someone else."})
    refused = _post(app_client, f"{draft}/approve", old_page)
    assert "Not approved" in refused and "someone else" in refused, refused
    with get_session_factory()() as db:
        assert db.scalar(select(AuditEvent).where(AuditEvent.event_type == "draft.approved")) is None
    now = _form(app_client.get(f"/incidents/{incident}").text, f"{draft}/approve")
    assert "msg=" in _post(app_client, f"{draft}/approve", now)


# --- the same through the API ---------------------------------------------------------


def test_an_api_user_who_sends_what_they_read_undoes_nothing(app_client, incident):
    """`seen` is optional: a script that owns the facts can leave it out."""
    url, analyst = f"/api/incidents/{incident}", bearer(app_client, "analyst")
    read = app_client.get(url, headers=analyst).json()
    mine = {"facts": {**read["facts"], "downtime_minutes": 10}, "seen": read["facts_version"]}
    theirs = {"facts": {**read["facts"], "affected_clients_pct": 90}, "seen": read["facts_version"]}

    assert app_client.patch(f"{url}/facts", headers=analyst, json=theirs).status_code == 200
    refused = app_client.patch(f"{url}/facts", headers=analyst, json=mine)
    assert refused.status_code == 409 and "Read it again" in refused.json()["detail"]
    assert _facts(app_client, incident) == theirs["facts"]

    again = app_client.get(url, headers=analyst).json()["facts_version"]
    assert app_client.patch(f"{url}/facts", headers=analyst, json={**mine, "seen": again}).status_code == 200
    unseen = {"facts": theirs["facts"]}
    assert app_client.patch(f"{url}/facts", headers=analyst, json=unseen).status_code == 200


def test_an_api_user_edits_and_approves_only_the_text_they_read(app_client, incident):
    compliance = bearer(app_client, "compliance")
    classify_and_confirm(app_client, incident, compliance)
    url = f"/api/incidents/{incident}/drafts"
    body = {"framework": "dora", "stage": "dora_initial"}
    draft = app_client.post(url, headers=compliance, json=body).json()
    url, read = f"{url}/{draft['id']}", draft["content_version"]

    theirs = app_client.patch(url, headers=compliance, json={"content": "Theirs", "seen": read}).json()
    mine = app_client.patch(url, headers=compliance, json={"content": "Mine", "seen": read})
    assert mine.status_code == 409 and theirs["content"] == "Theirs"
    assert app_client.post(f"{url}/approve", headers=compliance, json={"seen": read}).status_code == 409
    now = {"seen": theirs["content_version"]}
    approved = app_client.post(f"{url}/approve", headers=compliance, json=now)
    assert approved.status_code == 200 and approved.json()["status"] == "approved"
