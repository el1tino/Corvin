"""Cross-site request protection (app/auth/origin.py)."""

import pytest
from conftest import PASSWORD, USERS, bearer

ADMIN = USERS["admin"][0]
EVIL = "https://evil.example"
FORM = {"entity_name": "Hijacked BV", "default_timezone": "Europe/Brussels"}


def login(client):
    resp = client.post("/login", data={"username": ADMIN, "password": PASSWORD}, follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"] == "/dashboard"


def entity_name(client):
    return client.get("/api/config", headers=bearer(client, "admin")).json()["entity_name"]


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": EVIL},
        {"Referer": f"{EVIL}/innocent-page"},  # no Origin: the Referer decides
        {"Origin": "null"},  # sandboxed frames send "null"
        {"Origin": "http://testserver.evil.example"},  # a lookalike host is still another site
    ],
)
def test_forged_form_post_with_the_victims_cookie_is_refused(app_client, headers):
    login(app_client)
    resp = app_client.post("/settings", data=FORM, headers=headers, follow_redirects=False)
    assert resp.status_code == 403
    assert "Cross-site request refused" in resp.json()["detail"]
    assert entity_name(app_client) == ""  # nothing was saved


def test_same_site_form_posts_still_work(app_client):
    login(app_client)
    for headers in ({"Origin": "http://testserver"}, {"Referer": "http://testserver/settings"}, {}):
        resp = app_client.post("/settings", data=FORM, headers=headers, follow_redirects=False)
        assert resp.status_code == 303, headers
    assert entity_name(app_client) == "Hijacked BV"


def test_cookie_authenticated_json_api_is_covered_too(app_client):
    login(app_client)
    resp = app_client.patch("/api/config", json={"entity_name": "x"}, headers={"Origin": EVIL})
    assert resp.status_code == 403


def test_another_site_cannot_sign_a_user_in(app_client):
    resp = app_client.post(
        "/login",
        data={"username": ADMIN, "password": PASSWORD},
        headers={"Origin": EVIL},
        follow_redirects=False,
    )
    assert resp.status_code == 403 and "set-cookie" not in resp.headers


def test_bearer_token_calls_are_not_affected(app_client):
    headers = {**bearer(app_client, "admin"), "Origin": EVIL}
    resp = app_client.patch("/api/config", json={"entity_name": "Via API"}, headers=headers)
    assert resp.status_code == 200 and resp.json()["entity_name"] == "Via API"


def test_reads_are_not_affected(app_client):
    login(app_client)
    assert app_client.get("/dashboard", headers={"Origin": EVIL}).status_code == 200


def test_a_trusted_origin_can_be_configured_for_a_proxy(app_client, monkeypatch):
    from app.config import get_settings

    proxy = {"Origin": "https://corvin.example.eu"}
    login(app_client)
    assert app_client.post("/settings", data=FORM, headers=proxy, follow_redirects=False).status_code == 403

    monkeypatch.setenv("TRUSTED_ORIGINS", "https://corvin.example.eu, https://other.example.eu")
    get_settings.cache_clear()
    assert app_client.post("/settings", data=FORM, headers=proxy, follow_redirects=False).status_code == 303
