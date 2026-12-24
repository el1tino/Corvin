"""The menu, dashboard and settings pages over HTTP, as each role sees them."""

import re

from conftest import PASSWORD, USERS, approve_checks, bearer, classify_and_confirm, post_webhook, send_draft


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
    assert [label for _, label in nav_links(html)] == ["Dashboard", "Breaches", "Rules"]
    assert ">New incident</a>" in html and "Alice Analyst" in html and ">AA<" in html

    login(app_client, "compliance")
    assert [label for _, label in nav_links(app_client.get("/dashboard").text)] == [
        "Dashboard",
        "Breaches",
        "Rules",
        "Audit",
    ]

    login(app_client, "admin")
    assert [label for _, label in nav_links(app_client.get("/dashboard").text)] == [
        "Dashboard",
        "Breaches",
        "Rules",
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
    assert 'class="tabs"' not in html


def test_dashboard_counts_views_and_links(app_client):
    compliance = bearer(app_client, "compliance")
    overdue_id = post_webhook(app_client)["id"]  # aware 2026-03-10: GDPR's 72 hours long passed
    classify_and_confirm(app_client, overdue_id, compliance)
    fresh_id = post_webhook(app_client, {"title": "EDR alert", "source_system": "wazuh", "facts": {}})["id"]

    login(app_client, "compliance")
    html = app_client.get("/dashboard").text
    counts = re.findall(r'>\s*([^<>]+?) <span class="tab-count">(\d+)</span>', html)
    assert {label: int(n) for label, n in counts} == {
        "All open": 2, "Overdue": 1, "Due within 24h": 0, "Awaiting sign-off": 0, "Not classified": 1,
        "Closed": 0, "Closed with exceptions": 0,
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
    assert send_draft(app_client, incident_id, draft["id"], compliance).status_code == 200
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
    assert "Times are shown in Europe/Amsterdam" in app_client.get("/dashboard").text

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
        "nis2_identified_entity": True,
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


def test_brand_assets_are_served_and_used(app_client):
    cover = app_client.get("/login").text
    login(app_client, "analyst")
    pages = cover + app_client.get("/dashboard").text
    for asset, kind, start in (
        ("brand/corvin-stacked-midnight.svg", "image/svg+xml", b"<svg "),
        ("brand/corvin-horizontal-midnight.svg", "image/svg+xml", b"<svg "),
        ("brand/corvin-raven-midnight.svg", "image/svg+xml", b"<svg "),
        ("brand/favicon.svg", "image/svg+xml", b"<svg "),
        ("brand/favicon.ico", "image/", b"\x00\x00\x01\x00"),
        ("brand/apple-touch-icon.png", "image/png", b"\x89PNG\r\n\x1a\n"),
        ("fonts/archivo-latin.woff2", "font/woff2", b"wOF2"),
    ):
        assert f"/static/{asset}" in pages, asset
        resp = app_client.get(f"/static/{asset}")
        assert resp.status_code == 200 and resp.content.startswith(start), asset
        assert resp.headers["content-type"].startswith(kind), asset
    # The login page is a cover: the logo once, and no menu.
    assert cover.count("<img") == 1 and "<nav" not in cover


def test_every_file_the_stylesheet_names_is_served_from_here(app_client):
    """The Content-Security-Policy allows fonts and pictures from this server
    only, and the font's licence has to travel with it."""
    css = app_client.get("/static/style.css").text
    named = re.findall(r"url\(\"([^\"]+)\"\)", css)
    assert named and css.count("url(") == len(named)
    for path in [*named, "fonts/OFL.txt"]:
        assert app_client.get(f"/static/{path}").status_code == 200, path
