"""The whole audit trail for compliance and admins: every event, including
those that belong to no incident; filters, search and paging; verifying the
chain on demand (and recording that someone did); and the full export."""

import re
from datetime import datetime

from conftest import PASSWORD, USERS, bearer, post_webhook, tamper
from sqlalchemy import text

from app.audit.models import AuditEventRecord
from app.audit.service import append_event
from app.audit.verify import verify_chain
from app.services import audit_log_service


def login(client, role):
    resp = client.post(
        "/login", data={"username": USERS[role][0], "password": PASSWORD}, follow_redirects=False
    )
    assert resp.status_code == 303


def session():
    from app.database import get_session_factory

    return get_session_factory()()


def seed_mixed_trail(client):
    """An incident, an account change and a settings change."""
    admin = bearer(client, "admin")
    incident_id = post_webhook(client)["id"]
    user = {
        "email": "dan@example.eu",
        "full_name": "Dan Developer",
        "role": "analyst",
        "password": "temp-pass-for-dan",
    }
    assert client.post("/api/users", headers=admin, json=user).status_code == 201
    assert (
        client.put("/api/config", headers=admin, json={"default_timezone": "Europe/Paris"}).status_code == 200
    )
    return incident_id


def rows(html):
    return re.findall(r'<td class="cell-seq"[^>]*>(\d+)</td>', html)


# --- access ----------------------------------------------------------------------


def test_only_compliance_and_admin_reach_the_trail(app_client):
    login(app_client, "analyst")
    for method, path in (("get", "/audit"), ("post", "/audit/verify")):
        resp = getattr(app_client, method)(path, follow_redirects=False)
        assert resp.status_code == 303 and resp.headers["location"].startswith(
            "/dashboard?err=Only%20compliance"
        )

    analyst = bearer(app_client, "analyst")
    app_client.cookies.clear()
    assert app_client.get("/api/audit", headers=analyst).status_code == 403
    assert app_client.post("/api/audit/verify", headers=analyst).status_code == 403
    assert app_client.get("/api/audit/export", headers=analyst).status_code == 403
    assert app_client.get("/api/audit").status_code == 401

    for role in ("compliance", "admin"):
        login(app_client, role)
        assert app_client.get("/audit").status_code == 200
        assert app_client.get("/api/audit").status_code == 200


# --- browsing --------------------------------------------------------------------


def test_events_outside_any_incident_are_visible(app_client):
    incident_id = seed_mixed_trail(app_client)
    login(app_client, "compliance")
    html = app_client.get("/audit").text
    assert "created dan@example.eu (Dan Developer, analyst)" in html
    assert "config.updated" in html and "incident.created" in html and "user.created" in html
    # Newest first, with a link to the incident where there is one.
    seqs = [int(s) for s in rows(html)]
    assert seqs == sorted(seqs, reverse=True)
    assert f'href="/incidents/{incident_id}"' in html


def test_filters_by_kind(app_client):
    seed_mixed_trail(app_client)
    headers = bearer(app_client, "compliance")

    def types(kind):
        resp = app_client.get("/api/audit", headers=headers, params={"kind": kind})
        return {e["event_type"] for e in resp.json()}, int(resp.headers["X-Total-Count"])

    accounts, n_accounts = types("accounts")
    settings, n_settings = types("settings")
    incidents, n_incidents = types("incidents")
    records, n_records = types("records")
    everything, n_all = types("all")
    assert accounts == {"user.created"} and settings == {"config.updated"}
    assert incidents and all(
        t.split(".")[0] in {"incident", "classification", "draft", "reminder"} for t in incidents
    )
    assert records == {"records.committed"}
    assert n_accounts + n_settings + n_incidents + n_records == n_all
    # An unknown kind means everything, not an error.
    assert types("bogus") == (everything, n_all)

    login(app_client, "compliance")
    html = app_client.get("/audit?kind=accounts").text
    assert re.search(r'href="/audit\?kind=accounts" aria-current="page"', html)
    assert "user.created" in html and "config.updated" not in html


def test_search_matches_who_and_what_literally(app_client):
    seed_mixed_trail(app_client)
    headers = bearer(app_client, "compliance")
    by_actor = app_client.get("/api/audit", headers=headers, params={"q": "ada admin"}).json()
    assert by_actor and all("Ada Admin" in e["actor_label"] for e in by_actor)
    by_what = app_client.get("/api/audit", headers=headers, params={"q": "dan@example"}).json()
    assert [e["event_type"] for e in by_what] == ["user.created"]
    # Wildcards are text, not patterns.
    assert app_client.get("/api/audit", headers=headers, params={"q": "%"}).json() == []
    one = by_what[0]
    assert (
        app_client.get("/api/audit", headers=headers, params={"q": one["hash"]}).json()[0]["id"] == one["id"]
    )

    login(app_client, "compliance")
    html = app_client.get("/audit?q=dan%40example").text
    assert "Showing events matching" in html and len(rows(html)) == 1


def test_paging(app_client):
    db = session()
    for n in range(audit_log_service.PAGE_SIZE + 30):
        append_event(db, event_type="config.updated", summary=f"Bulk change {n:03d}")
    db.commit()
    db.close()

    login(app_client, "admin")
    first = app_client.get("/audit").text
    assert len(rows(first)) == audit_log_service.PAGE_SIZE and "Page 1 of 2" in first
    assert "Bulk change 129" in first and "Bulk change 000" not in first
    second = app_client.get("/audit?page=2").text
    assert len(rows(second)) == 30 and "Bulk change 000" in second
    # Out-of-range pages clamp instead of failing.
    assert "Page 2 of 2" in app_client.get("/audit?page=99").text

    headers = bearer(app_client, "admin")
    resp = app_client.get("/api/audit", headers=headers, params={"limit": 10, "offset": 125})
    assert resp.headers["X-Total-Count"] == "130" and len(resp.json()) == 5


# --- verification ----------------------------------------------------------------


def test_verifying_records_who_checked_and_what_they_found(app_client):
    seed_mixed_trail(app_client)
    login(app_client, "compliance")
    assert "Not verified yet" in app_client.get("/audit").text

    resp = app_client.post("/audit/verify", follow_redirects=False)
    assert resp.status_code == 303 and "Audit%20trail%20intact" in resp.headers["location"]
    html = app_client.get("/audit").text
    assert re.search(r"Last verified .* by Cara Compliance \(compliance\):", html)
    assert "intact" in html

    db = session()
    try:
        check = audit_log_service.last_verification(db)
        assert check.payload["ok"] is True and check.actor_label == "Cara Compliance (compliance)"
        # The check itself is part of the chain and verifies too.
        assert audit_log_service.verify_full_trail(db).ok
    finally:
        db.close()

    api = app_client.post("/api/audit/verify", headers=bearer(app_client, "admin")).json()
    # Nothing happened since that check, so this one covers exactly up to it.
    assert api["ok"] is True and api["events_checked"] == check.seq


def test_tampering_is_reported_and_recorded(app_client):
    seed_mixed_trail(app_client)
    db = session()
    tamper(db, text("UPDATE audit_events SET summary = 'nothing happened' WHERE seq = 2"))
    db.close()

    login(app_client, "admin")
    resp = app_client.post("/audit/verify", follow_redirects=False)
    assert "BROKEN%20at%20event%20%232" in resp.headers["location"]
    html = app_client.get(resp.headers["location"]).text
    assert "flash-error" in html and "broken" in html

    api = app_client.post("/api/audit/verify", headers=bearer(app_client, "admin")).json()
    assert api["ok"] is False and api["first_broken_seq"] == 2
    export = app_client.get("/api/audit/export", headers=bearer(app_client, "admin")).json()
    assert export["chain_integrity"]["ok"] is False


# --- export ----------------------------------------------------------------------


def test_export_is_the_full_chain_and_verifies_offline(app_client):
    seed_mixed_trail(app_client)
    resp = app_client.get("/api/audit/export", headers=bearer(app_client, "compliance"))
    assert resp.status_code == 200
    assert re.match(
        r'attachment; filename="corvin-audit-trail-\d{8}-\d{6}\.json"', resp.headers["content-disposition"]
    )
    export = resp.json()
    assert export["chain_integrity"]["ok"] is True
    events = export["events"]
    assert [e["seq"] for e in events] == list(range(1, len(events) + 1))
    assert {"user.created", "config.updated", "incident.created"} <= {e["event_type"] for e in events}

    # Rebuild the chain from the file alone, as an auditor would. The
    # decrypted `content` of format 4 incident events is checked separately
    # against content_mac (scripts/verify_audit_export.py).
    records = [
        AuditEventRecord(
            **{k: v for k, v in e.items() if k not in ("content", "created_at")},
            created_at=datetime.fromisoformat(e["created_at"]),
        )
        for e in events
    ]
    assert verify_chain(records).ok
    # And a single edited byte in the file is caught.
    records[0] = AuditEventRecord(**{**records[0].__dict__, "summary": records[0].summary + "!"})
    assert not verify_chain(records).ok


def test_audit_link_in_menu_and_empty_state(app_client):
    login(app_client, "compliance")
    html = app_client.get("/audit?q=no-such-thing").text
    assert 'href="/audit" aria-current="page">Audit<' in html
    assert "No events match this filter." in html


def test_the_page_opens_on_what_people_did_and_says_what_it_leaves_out(app_client):
    post_webhook(app_client)
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    html = app_client.get("/audit").text
    assert "incident.created" in html and "records.committed" not in html
    assert re.search(r"[1-9]\d* record commitments? .*? not listed here", html, re.S)
    assert 'href="/audit?kind=all"' in html
    everything = app_client.get("/audit?kind=all").text
    assert "records.committed" in everything and "not listed here" not in everything
    # A search that only finds commitments says so instead of "nothing".
    found = app_client.get("/audit?q=records.committed").text
    assert (
        "No events match this filter" in found and 'href="/audit?kind=all&amp;q=records.committed"' in found
    )


def test_the_api_still_lists_everything_by_default(app_client):
    post_webhook(app_client)
    events = app_client.get("/api/audit", headers=bearer(app_client, "compliance")).json()
    assert "records.committed" in {e["event_type"] for e in events}


def test_a_changed_time_reads_as_a_time(app_client):
    incident = post_webhook(app_client)
    app_client.patch(
        f"/api/incidents/{incident['id']}/facts",
        headers=bearer(app_client, "analyst"),
        json={"facts": {}, "awareness_at": "2026-01-02T03:04:05Z"},
    )
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    html = app_client.get("/audit").text
    assert re.search(
        r"changed the awareness time from \d{4}-\d\d-\d\d \d\d:\d\d UTC to 2026-01-02 03:04 UTC", html
    )
