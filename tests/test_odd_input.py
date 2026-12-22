"""Input nobody means to send: a date from an unset field, a
hand-edited address, text no database can hold. Each is refused with a reason
or read as what it is, and nothing breaks for anyone else."""

from __future__ import annotations

import json

import pytest

from tests.conftest import (
    ON_POSTGRES,
    PASSWORD,
    USERS,
    bearer,
    classify_and_confirm,
    post_webhook,
    send_webhook,
)

HALF_A_CHARACTER = "\ud83d"  # the first half of an emoji, as a cut-off text can hold


def _login(client, role: str = "compliance") -> None:
    resp = client.post(
        "/login", data={"username": USERS[role][0], "password": PASSWORD}, follow_redirects=False
    )
    assert resp.status_code == 303


def _json(client, method: str, path: str, body: str, role: str = "compliance"):
    """`body` as it stands: json= would not write NaN or half a character."""
    headers = {**bearer(client, role), "Content-Type": "application/json"}
    return client.request(method, path, content=body, headers=headers)


# --- dates -------------------------------------------------------------------------------


def test_a_form_names_a_year_that_cannot_be_right(app_client):
    incident_id = post_webhook(app_client)["id"]
    _login(app_client)
    for typed in ("9999-12-31T23:59", "9999-12-31T23:59:59-12:00", "0001-01-01T00:00"):
        for zone in ("Europe/Helsinki", "America/New_York"):
            form = {"awareness_at": typed, "time_zone": zone}
            resp = app_client.post(f"/incidents/{incident_id}/awareness", data=form)
            assert resp.status_code == 200
            assert f"The awareness time is in the year {int(typed[:4])}: check the year" in resp.text


def test_the_api_and_the_webhook_name_it_too(app_client):
    """0001-01-01 is what .NET sends for a time nobody set. It must not start
    a deadline."""
    for moment in ("0001-01-01T00:00:00Z", "0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-12:00"):
        for name in ("detected_at", "awareness_at"):
            alert = {"title": "Odd time", name: moment}
            resp = _json(app_client, "POST", "/api/incidents", json.dumps(alert))
            assert resp.status_code == 422 and "check the year" in resp.text
            resp = send_webhook(app_client, alert)
            assert resp.status_code == 422 and "check the year" in resp.text


# --- addresses edited by hand ------------------------------------------------------------


def test_an_impossible_page_number_shows_a_page(app_client):
    _login(app_client, "admin")
    for page in ("9" * 40, "9" * 5000, "\u00b2", "-1", "two"):
        for path in ("/dashboard", "/audit"):
            assert app_client.get(path, params={"page": page}).status_code == 200, (path, page[:50])


def test_an_impossible_offset_is_refused(app_client):
    headers = bearer(app_client, "admin")
    for path in ("/api/incidents", "/api/audit"):
        assert app_client.get(path, params={"offset": "9" * 40}, headers=headers).status_code == 422


def test_confirming_a_classification_that_is_not_there_says_so(app_client):
    incident_id = post_webhook(app_client)["id"]
    _login(app_client)
    resp = app_client.post(f"/incidents/{incident_id}/confirm", data={"run_id": "gone"})
    assert resp.status_code == 200
    assert "Classification run not found for this incident" in resp.text


# --- text that cannot be stored ----------------------------------------------------------


@pytest.mark.skipif(not ON_POSTGRES, reason="SQLite stores a zero byte and any length")
def test_what_the_database_cannot_hold_is_a_bad_request(app_client):
    """Postgres refuses a zero byte anywhere in a text."""
    incident_id = post_webhook(app_client)["id"]
    headers = bearer(app_client, "compliance")
    for path in ("/api/incidents/a%00b", "/api/audit?q=a%00b"):
        resp = app_client.get(path, headers=headers)
        assert resp.status_code == 400, path
        assert "cannot be stored or searched for" in resp.json()["detail"]
    resp = app_client.get("/dashboard?q=%00", headers={"Accept": "text/html"})
    assert resp.status_code == 400 and "That did not work" in resp.text
    # Nothing is left half done.
    assert app_client.get(f"/api/incidents/{incident_id}", headers=headers).status_code == 200


def test_half_a_character_is_refused(app_client):
    incident_id = post_webhook(app_client)["id"]
    run = classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    assert run["regulatory_profile"]
    reason = "The branch reports under national law as well"
    for path, body in (
        ("profile", {"nis2_override_reason": HALF_A_CHARACTER, "reason": reason}),
        ("profile", {"reason": reason + HALF_A_CHARACTER}),
        ("reopen", {"reason": reason + HALF_A_CHARACTER}),
    ):
        resp = _json(app_client, "POST", f"/api/incidents/{incident_id}/{path}", json.dumps(body))
        assert resp.status_code == 422, resp.text
    resp = _json(app_client, "POST", "/api/incidents", json.dumps({"title": f"Cut off {HALF_A_CHARACTER}"}))
    assert resp.status_code == 422


def test_a_number_json_cannot_carry_is_refused(app_client):
    for number in ("NaN", "Infinity", "1e999", "9" * 5000):
        body = f'{{"title": "Odd number", "facts": {{"affected_clients_count": {number}}}}}'
        assert _json(app_client, "POST", "/api/incidents", body).status_code in (400, 422), number[:20]


def test_a_refusal_does_not_repeat_the_password(app_client):
    too_long = PASSWORD * 20
    body = json.dumps({"current_password": PASSWORD, "new_password": too_long})
    resp = _json(app_client, "POST", "/auth/password", body)
    assert resp.status_code == 422 and "at most 200 characters" in resp.text
    assert PASSWORD not in resp.text


def test_a_name_or_email_too_long_to_store_says_so(app_client):
    _login(app_client, "admin")
    form = {"role": "analyst", "password": "Longenough!2026x"}
    resp = app_client.post("/users", data={**form, "email": "a@example.eu", "full_name": "x" * 201})
    assert "at most 200 characters" in resp.text
    resp = app_client.post("/users", data={**form, "email": f"{'a' * 320}@example.eu", "full_name": "A"})
    assert "at most 320 characters" in resp.text
    analyst = next(
        u["id"]
        for u in app_client.get("/api/users", headers=bearer(app_client, "admin")).json()
        if u["email"] == USERS["analyst"][0]
    )
    resp = app_client.post(f"/users/{analyst}", data={"full_name": "x" * 201, "role": "analyst"})
    assert "at most 200 characters" in resp.text
