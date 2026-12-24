"""After logging in you land where you were going, and a form sent after the
session ended says that it was not saved."""

from urllib.parse import parse_qs, urlsplit

import pytest
from conftest import DEMO_WEBHOOK_PAYLOAD, PASSWORD, USERS, post_webhook

LOGIN = {"username": USERS["analyst"][0], "password": PASSWORD}


def _query(resp):
    parts = urlsplit(resp.headers["location"])
    assert parts.path == "/login"
    query = {k: v[0] for k, v in parse_qs(parts.query).items()}
    assert ("sig" in query) == ("err" in query)  # tests/test_page_messages.py
    query.pop("sig", None)
    return query


def test_a_link_from_a_reminder_survives_the_login_and_a_wrong_password(app_client):
    page = f"/incidents/{post_webhook(app_client, DEMO_WEBHOOK_PAYLOAD)['id']}"
    app_client.cookies.clear()
    asked = app_client.get(f"{page}?view=x&y=1", follow_redirects=False)
    assert _query(asked) == {"next": f"{page}?view=x&y=1"}
    form = app_client.get(asked.headers["location"]).text
    assert f'name="next" value="{page}?view=x&amp;y=1"' in form

    wrong = app_client.post("/login", data={**LOGIN, "password": "no", "next": page}, follow_redirects=False)
    assert _query(wrong) == {"next": page, "err": "Incorrect email or password"}
    right = app_client.post("/login", data={**LOGIN, "next": page}, follow_redirects=False)
    assert right.headers["location"] == page


def test_a_form_sent_after_the_session_ended_says_nothing_was_saved(app_client):
    page = f"/incidents/{post_webhook(app_client, DEMO_WEBHOOK_PAYLOAD)['id']}"
    app_client.cookies.clear()
    query = _query(app_client.post(f"{page}/facts", data={}, follow_redirects=False))
    assert query["next"] == page and "was not saved" in query["err"]
    assert "next" not in _query(app_client.post("/settings", data={}, follow_redirects=False))


@pytest.mark.parametrize(
    "target",
    [
        "https://evil.example",
        "//evil.example",
        "/\\evil.example",
        "/\t/evil.example",
        "\\\\evil.example",
        "javascript:alert(1)",
        "/ok\r\nSet-Cookie: x=1",
        "evil.example",
    ],
)
def test_the_login_never_leads_to_another_site(app_client, target):
    resp = app_client.post("/login", data={**LOGIN, "next": target}, follow_redirects=False)
    assert resp.headers["location"] == "/dashboard"
    assert "evil" not in app_client.get("/login", params={"next": target}).text
