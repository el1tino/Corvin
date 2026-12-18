"""The menu, dashboard and settings pages over HTTP, as each role sees them."""

import re

from conftest import PASSWORD, USERS, approve_checks, bearer, classify_and_confirm, post_webhook


def login(client, role):
    resp = client.post(
        "/login", data={"username": USERS[role][0], "password": PASSWORD}, follow_redirects=False
    )
    assert resp.status_code == 303


def nav_links(html):
    nav = re.search(r'<nav class="mainnav".*?</nav>', html, re.S).group(0)
    return re.findall(r'<a href="([^"]+)"(?: aria-current="page")?>([^<]+)</a>', nav)


def current_nav(html):
    nav = re.search(r'<nav class="mainnav".*?</nav>', html, re.S).group(0)
    return re.findall(r'aria-current="page">([^<]+)</a>', nav)


# --- menu --------------------------------------------------------------------


def test_menu_is_role_aware(app_client):
    login(app_client, "analyst")
    html = app_client.get("/dashboard").text
    assert [label for _, label in nav_links(html)] == ["Dashboard"]
    assert "+ New incident" in html and "Alice Analyst" in html and ">AA<" in html

    login(app_client, "compliance")
    assert [label for _, label in nav_links(app_client.get("/dashboard").text)] == ["Dashboard", "Audit"]

    login(app_client, "admin")
    assert [label for _, label in nav_links(app_client.get("/dashboard").text)] == [
        "Dashboard",
        "Audit",
        "Users",
        "Settings",
    ]


def test_menu_marks_the_current_page(app_client):
    login(app_client, "admin")
    assert current_nav(app_client.get("/dashboard").text) == ["Dashboard"]
    assert current_nav(app_client.get("/settings").text) == ["Settings"]
    new_page = app_client.get("/incidents/new").text
    assert current_nav(new_page) == []
    assert 'href="/incidents/new" aria-current="page"' in new_page
    incident_id = post_webhook(app_client)["id"]
    # An incident page belongs under Dashboard.
    assert current_nav(app_client.get(f"/incidents/{incident_id}").text) == ["Dashboard"]


def test_every_page_has_a_skip_link_to_main(app_client):
    login(app_client, "analyst")
    for path in ("/dashboard", "/incidents/new"):
        html = app_client.get(path).text
        assert 'class="skip-link" href="#main"' in html and 'id="main"' in html


# --- dashboard ---------------------------------------------------------------


def test_empty_dashboard_offers_a_way_in(app_client):
    login(app_client, "analyst")
    html = app_client.get("/dashboard").text
    assert "No incidents yet" in html and 'href="/incidents/new"' in html
    assert 'class="tiles"' not in html


def test_dashboard_tiles_views_and_links(app_client):
    compliance = bearer(app_client, "compliance")
    overdue_id = post_webhook(app_client)["id"]  # aware 2026-03-10: GDPR's 72 hours long passed
    classify_and_confirm(app_client, overdue_id, compliance)
    fresh_id = post_webhook(app_client, {"title": "EDR alert", "source_system": "wazuh", "facts": {}})["id"]

    login(app_client, "compliance")
    html = app_client.get("/dashboard").text
    tiles = re.findall(r'<span class="tile-count">(\d+)</span>\s*<span class="tile-label">([^<]+)', html)
    assert {label: int(n) for n, label in tiles} == {
        "Overdue": 1, "Due within 24h": 0, "Awaiting sign-off": 0, "Not classified": 1, "Open": 2,
    }  # fmt: skip

    # Titles are real links (keyboard and screen-reader reachable), and the
    # overdue incident is on top with an urgent call to action.
    links = re.findall(r'class="incident-link" href="/incidents/([^"]+)"', html)
    assert links == [overdue_id, fresh_id]
    # DORA is classified now, more than 24h after awareness, so its initial
    # notification is due in 4 hours (2025/301 Art. 5(2)); GDPR's 72 hours
    # from awareness are what is overdue.
    assert 'class="action action-urgent"' in html
    assert "Draft GDPR supervisory authority notification" in html
    assert "overdue by" in html

    overdue_view = app_client.get("/dashboard?view=overdue").text
    assert re.findall(r'class="incident-link" href="/incidents/([^"]+)"', overdue_view) == [overdue_id]
    assert 'href="/dashboard?view=overdue" aria-current="page"' in overdue_view

    empty_view = app_client.get("/dashboard?view=due_soon").text
    assert "No deadline falls in the next 24 hours" in empty_view
    # An unknown view falls back to all open incidents rather than erroring.
    assert app_client.get("/dashboard?view=bogus").status_code == 200


def test_api_nearest_deadline_skips_a_submitted_milestone(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id = post_webhook(app_client)["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    draft = app_client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "dora", "stage": "dora_initial"},
        headers=compliance,
    ).json()
    app_client.post(f"/api/incidents/{incident_id}/drafts/{draft['id']}/submitted", headers=compliance)
    approve_checks(app_client, incident_id)  # a second person checks the submission (C6)

    clocks = app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()["clocks"]
    initial = next(
        d for d in clocks["frameworks"]["dora"]["deadlines"] if d["label"] == "Initial notification"
    )
    assert initial["met"] is True
    assert clocks["nearest_deadline"]["label"] != "Initial notification"
    assert clocks["nearest_deadline"]["framework"] in {"dora", "gdpr"}

    # The incident page agrees: the met milestone reads "submitted", not overdue.
    login(app_client, "compliance")
    page = app_client.get(f"/incidents/{incident_id}").text
    assert re.search(r"Initial notification.*?action-done\">submitted", page, re.S)


# --- settings ------------------------------------------------------------------


def test_settings_is_admin_only(app_client):
    login(app_client, "compliance")
    for resp in (
        app_client.get("/settings", follow_redirects=False),
        app_client.post("/settings", data={"entity_name": "x"}, follow_redirects=False),
    ):
        assert resp.status_code == 303 and resp.headers["location"].startswith("/dashboard?err=")


def test_admin_saves_settings_and_the_change_is_audited(app_client):
    login(app_client, "admin")
    form = {
        "entity_name": "Acme Fintech BV",
        "member_state": "nl",  # normalised to upper case
        "default_timezone": "Europe/Amsterdam",
        "dora_authority_name": "De Nederlandsche Bank",
    }
    resp = app_client.post("/settings", data=form, follow_redirects=False)
    assert resp.status_code == 303 and "Saved" in resp.headers["location"]

    admin = bearer(app_client, "admin")
    config = app_client.get("/api/config", headers=admin).json()
    assert config["member_state"] == "NL" and config["default_timezone"] == "Europe/Amsterdam"
    assert "Times shown in Europe/Amsterdam" in app_client.get("/dashboard").text

    resp = app_client.post("/settings", data=form, follow_redirects=False)
    assert "No%20changes" in resp.headers["location"]

    from app.audit.service import list_all_events
    from app.database import get_session_factory

    db = get_session_factory()()
    try:
        events = [e for e in list_all_events(db) if e.event_type == "config.updated"]
    finally:
        db.close()
    assert len(events) == 1  # the unchanged resubmission wrote nothing
    assert events[0].payload["changes"]["member_state"] == {"from": "", "to": "NL"}
    assert events[0].actor_label == "Ada Admin (admin)"


def test_invalid_settings_are_rejected_without_losing_input(app_client):
    login(app_client, "admin")
    resp = app_client.post(
        "/settings",
        data={"entity_name": "Typed by hand", "member_state": "NLD", "default_timezone": "Europe/Amsterdm"},
    )
    assert resp.status_code == 422
    assert "Nothing was saved" in resp.text and "unknown timezone" in resp.text
    assert 'value="Typed by hand"' in resp.text and 'value="Europe/Amsterdm"' in resp.text
    assert resp.text.count('aria-invalid="true"') == 2

    admin = bearer(app_client, "admin")
    assert app_client.get("/api/config", headers=admin).json()["entity_name"] == ""
    # The pages still render: a bad timezone never reached the database.
    assert app_client.get("/dashboard").status_code == 200


def test_api_changes_only_the_fields_it_is_sent(app_client):
    admin = bearer(app_client, "admin")
    full = {
        "entity_name": "Acme Fintech BV",
        "member_state": "NL",
        "default_timezone": "Europe/Amsterdam",
        "dora_authority_name": "De Nederlandsche Bank",
        "dora_authority_contact": "incidents@dnb.example",
        "allow_non_eu_llm": True,
    }
    assert app_client.put("/api/config", json=full, headers=admin).status_code == 200

    for method in ("put", "patch"):
        name = f"Acme Payments BV ({method})"
        resp = getattr(app_client, method)("/api/config", json={"entity_name": name}, headers=admin)
        assert resp.status_code == 200
        config = resp.json()
        assert config["entity_name"] == name
        # Nothing that was left out was reset to a default.
        assert {k: config[k] for k in full if k != "entity_name"} == {
            k: v for k, v in full.items() if k != "entity_name"
        }

    from app.audit.service import list_all_events
    from app.database import get_session_factory

    db = get_session_factory()()
    try:
        changes = [e.payload["changes"] for e in list_all_events(db) if e.event_type == "config.updated"]
    finally:
        db.close()
    assert [sorted(c) for c in changes[1:]] == [["entity_name"], ["entity_name"]]

    # A partial update is still validated.
    bad = app_client.patch("/api/config", json={"member_state": "Netherlands"}, headers=admin)
    assert bad.status_code == 422


def test_api_rejects_an_unknown_timezone_too(app_client):
    admin = bearer(app_client, "admin")
    resp = app_client.put("/api/config", json={"default_timezone": "Mars/Olympus"}, headers=admin)
    assert resp.status_code == 422


def test_settings_shows_residency_and_the_admin_key(app_client):
    login(app_client, "admin")
    html = app_client.get("/settings").text
    assert "Data residency" in html and "off: no API key" in html
    assert 'name="allow_non_eu_llm"' in html and "checked" not in html
    # Defaults: non-EU provider, neither key turned: both are named as missing.
    result = re.search(r'id="residency-result">(.*?)</dd>', html, re.S).group(1)
    assert "blocked" in result and "ALLOW_NON_EU_LLM" in result and "no admin has confirmed" in result


def test_admin_confirming_non_eu_drafting_is_audited_but_not_enough_alone(app_client):
    login(app_client, "admin")
    form = {"default_timezone": "Europe/Brussels"}  # as stored; a browser sends every field
    resp = app_client.post("/settings", data={**form, "allow_non_eu_llm": "true"}, follow_redirects=False)
    assert resp.status_code == 303 and "Saved%201%20change" in resp.headers["location"]

    html = app_client.get("/settings").text
    assert re.search(r'name="allow_non_eu_llm"[^>]*checked', html, re.S)
    result = re.search(r'id="residency-result">(.*?)</dd>', html, re.S).group(1)
    assert "blocked" in result and "ALLOW_NON_EU_LLM" in result and "no admin" not in result

    residency = app_client.get("/api/config", headers=bearer(app_client, "admin")).json()["llm_residency"]
    assert residency["admin_allows_non_eu"] is True and residency["allowed"] is False

    # Unticking (the box is simply absent from the form) turns it back off.
    resp = app_client.post("/settings", data=form, follow_redirects=False)
    assert "Saved%201%20change" in resp.headers["location"]

    from app.audit.service import list_all_events
    from app.database import get_session_factory

    db = get_session_factory()()
    try:
        changes = [e.payload["changes"] for e in list_all_events(db) if e.event_type == "config.updated"]
    finally:
        db.close()
    assert changes == [
        {"allow_non_eu_llm": {"from": False, "to": True}},
        {"allow_non_eu_llm": {"from": True, "to": False}},
    ]


def test_drafting_sends_data_off_region_only_when_both_keys_agree(app_client, monkeypatch):
    """End to end: the stored admin setting really reaches the drafting guard."""
    from app.config import get_settings
    from app.drafting import llm_client

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setenv("LLM_PROVIDER_REGION", "non-eu")
    monkeypatch.setenv("ALLOW_NON_EU_LLM", "true")
    get_settings.cache_clear()
    sent = []

    def fake_complete(self, *, system, user):
        sent.append(user)
        return llm_client.Completion(text=user, served_by=self.model)

    monkeypatch.setattr(llm_client.AnthropicLLMClient, "complete", fake_complete)

    compliance = bearer(app_client, "compliance")
    admin = bearer(app_client, "admin")
    incident = post_webhook(app_client)
    classify_and_confirm(app_client, incident["id"], compliance)
    body = {"framework": "dora", "stage": "dora_initial"}
    url = f"/api/incidents/{incident['id']}/drafts"

    # The environment allows it, but no admin has confirmed: nothing leaves.
    first = app_client.post(url, json=body, headers=compliance).json()
    assert sent == [] and first["model_used"] != "claude-opus-5-5"

    stored = app_client.get("/api/config", headers=admin).json()
    editable = {k: v for k, v in stored.items() if k not in ("hosting_region", "llm_residency")}
    resp = app_client.put("/api/config", json={**editable, "allow_non_eu_llm": True}, headers=admin)
    assert resp.status_code == 200 and resp.json()["llm_residency"]["allowed"] is True

    second = app_client.post(url, json=body, headers=compliance).json()
    assert len(sent) == 1 and second["model_used"] == "claude-opus-5-5"

    from app.audit.service import list_all_events
    from app.database import get_session_factory

    db = get_session_factory()()
    try:
        notes = [e.payload["llm_note"] for e in list_all_events(db) if e.event_type == "draft.generated"]
    finally:
        db.close()
    assert "no admin has confirmed non-EU drafting" in notes[0]
    assert notes[1].startswith("Prose polished by claude-opus-5-5")


def test_brand_assets_are_served_and_used(app_client):
    page = app_client.get("/login").text
    for asset in ("corvin-wordmark-white.png", "corvin-logo.png", "favicon.png"):
        assert f"/static/brand/{asset}" in page
        resp = app_client.get(f"/static/brand/{asset}")
        assert resp.status_code == 200 and resp.content[:8] == b"\x89PNG\r\n\x1a\n"
