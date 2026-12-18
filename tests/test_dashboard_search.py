"""Search and paging on the dashboard and on GET /api/incidents."""

import re
from datetime import UTC, datetime, timedelta

import pytest
from conftest import PASSWORD, USERS, bearer

from app.api.routes_dashboard import dashboard_url
from app.models import Incident, IncidentSource, IncidentStatus
from app.services import dashboard_service

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def add_incidents(n, *, status=IncidentStatus.NEW, title="Incident {i}", start=0, **fields):
    """Insert incidents directly (the webhook is rate limited); created one
    minute apart, so a higher index is newer. Returns their ids."""
    from app.database import get_session_factory

    db = get_session_factory()()
    try:
        incidents = [
            Incident(
                title=title.format(i=i),
                source=IncidentSource.MANUAL,
                status=status,
                created_at=T0 + timedelta(minutes=i),
                **fields,
            )
            for i in range(start, start + n)
        ]
        db.add_all(incidents)
        db.commit()
        return [incident.id for incident in incidents]
    finally:
        db.close()


@pytest.fixture()
def admin_page(app_client):
    resp = app_client.post(
        "/login", data={"username": USERS["admin"][0], "password": PASSWORD}, follow_redirects=False
    )
    assert resp.status_code == 303
    return lambda url: app_client.get(url).text


def titles(html):
    return re.findall(r'class="incident-link" href="[^"]+">([^<]+)</a>', html)


def tab_counts(html):
    tabs = re.search(r'<nav class="tabs".*?</nav>', html, re.S).group(0)
    return {
        label.strip(): int(count)
        for label, count in re.findall(r">\s*([^<>]+?) <span class=\"tab-count\">(\d+)</span>", tabs)
    }


# --- paging -------------------------------------------------------------------


def test_closed_incidents_are_paged_newest_first(admin_page):
    add_incidents(120, status=IncidentStatus.CLOSED, title="Closed {i:03d}")

    first = admin_page("/dashboard?view=closed")
    assert titles(first)[:2] == ["Closed 119", "Closed 118"] and len(titles(first)) == 50
    assert "Showing 1 to 50 of 120" in first and "Page 1 of 3" in first
    assert 'rel="prev"' not in first and 'href="/dashboard?view=closed&amp;page=2" rel="next"' in first

    last = admin_page("/dashboard?view=closed&page=3")
    assert titles(last)[-1] == "Closed 000" and len(titles(last)) == 20
    assert "Showing 101 to 120 of 120" in last and 'rel="next"' not in last

    # Out-of-range and malformed page numbers land on a real page, not an error.
    assert titles(admin_page("/dashboard?view=closed&page=99")) == titles(last)
    assert titles(admin_page("/dashboard?view=closed&page=abc")) == titles(first)


def test_only_the_requested_page_of_closed_incidents_is_loaded(app_client, admin_page, monkeypatch):
    add_incidents(3)
    add_incidents(200, status=IncidentStatus.CLOSED, start=3)
    built = []
    real = dashboard_service.build_row
    monkeypatch.setattr(
        dashboard_service, "build_row", lambda inc, now, *rest: built.append(inc) or real(inc, now, *rest)
    )

    html = admin_page("/dashboard?view=closed")
    assert len(built) == 3 + 50  # every open incident, one page of closed ones
    assert tab_counts(html)["Closed"] == 200 and tab_counts(html)["All open"] == 3


def test_open_views_are_paged_too(admin_page):
    add_incidents(60, title="Open {i:02d}")
    html = admin_page("/dashboard?page=2")
    assert len(titles(html)) == 10 and "Showing 51 to 60 of 60" in html
    assert "Page 2 of 2" in html and 'href="/dashboard" rel="prev"' in html


def test_no_pager_when_everything_fits(admin_page):
    add_incidents(5)
    assert 'class="pager"' not in admin_page("/dashboard")


# --- search -------------------------------------------------------------------


def test_search_matches_title_description_source_and_id(admin_page):
    add_incidents(1, title="Ransomware on file server")
    add_incidents(1, title="Odd login", start=1, description="Possible RANSOMWARE precursor")
    add_incidents(1, title="EDR alert", start=2, source_reference="CS-4471")
    add_incidents(1, title="Phishing wave", start=3, source_system="proofpoint")
    [closed_id] = add_incidents(1, status=IncidentStatus.CLOSED, title="Old ransomware case", start=4)

    html = admin_page("/dashboard?q=ransomware")
    assert sorted(titles(html)) == ["Odd login", "Ransomware on file server"]
    assert tab_counts(html)["All open"] == 2 and tab_counts(html)["Closed"] == 1
    assert "only include incidents matching <strong>ransomware</strong>" in html
    # Tabs and tiles keep the search; "Clear search" drops it.
    assert 'href="/dashboard?view=closed&amp;q=ransomware"' in html
    assert '<a href="/dashboard">Clear search</a>' in html

    assert titles(admin_page("/dashboard?q=cs-4471")) == ["EDR alert"]
    assert titles(admin_page("/dashboard?q=Proofpoint")) == ["Phishing wave"]
    assert titles(admin_page(f"/dashboard?view=closed&q={closed_id}")) == ["Old ransomware case"]


def test_wildcards_in_a_search_are_literal(admin_page):
    add_incidents(1, title="Disk 100% full")
    add_incidents(1, title="Disk 1000 errors", start=1)
    assert titles(admin_page("/dashboard?q=100%25")) == ["Disk 100% full"]
    assert titles(admin_page("/dashboard?q=_")) == []


def test_a_search_with_no_matches_is_not_the_empty_state(admin_page):
    add_incidents(2)
    html = admin_page("/dashboard?q=nothing-like-this")
    assert "No incidents yet" not in html
    assert "No incident matching <strong>nothing-like-this</strong> in this view." in html
    assert re.search(r'<input type="search"[^>]*value="nothing-like-this"', html)


def test_search_text_is_escaped(admin_page):
    add_incidents(1)
    html = admin_page("/dashboard?q=%3Cscript%3Ealert(1)%3C/script%3E")
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html


def test_dashboard_url_leaves_out_defaults():
    assert dashboard_url() == "/dashboard"
    assert dashboard_url("open", "", 1) == "/dashboard"
    assert dashboard_url("closed", "a b&c", 2) == "/dashboard?view=closed&q=a+b%26c&page=2"


# --- API ----------------------------------------------------------------------


def test_api_list_searches_filters_and_pages(app_client):
    add_incidents(30, title="Open {i:02d}")
    add_incidents(12, status=IncidentStatus.CLOSED, title="Closed {i:02d}", start=30)
    headers = bearer(app_client, "analyst")

    resp = app_client.get("/api/incidents", params={"limit": 10, "offset": 5}, headers=headers)
    assert resp.headers["X-Total-Count"] == "42"
    # Newest first: Closed 41..30, then Open 29..00; skip 5, take 10.
    expected = [f"Closed {n}" for n in range(36, 29, -1)] + [f"Open {n}" for n in (29, 28, 27)]
    assert [i["title"] for i in resp.json()] == expected

    closed = app_client.get("/api/incidents", params={"status": "closed"}, headers=headers)
    assert closed.headers["X-Total-Count"] == "12" and {i["status"] for i in closed.json()} == {"closed"}
    open_ = app_client.get("/api/incidents", params={"status": "open", "q": "open 2"}, headers=headers)
    assert open_.headers["X-Total-Count"] == "10"  # Open 20 to Open 29

    for bad in ({"limit": 0}, {"limit": 501}, {"offset": -1}, {"status": "archived"}):
        assert app_client.get("/api/incidents", params=bad, headers=headers).status_code == 422
