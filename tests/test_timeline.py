"""The deadline line at the top of the incident page: what the deadlines run
from, now, and every report under every law, in order of time. It shows the
same deadlines as the tables further down, never its own."""

import re
from datetime import UTC, datetime, timedelta

from conftest import (
    DEMO_WEBHOOK_PAYLOAD,
    DORA_V2_NOT_MET,
    PASSWORD,
    USERS,
    approve_checks,
    bearer,
    classify_and_confirm,
    post_webhook,
    send_draft,
)


def _incident(client, *, aware_hours_ago: float, **changes) -> str:
    aware = datetime.now(UTC) - timedelta(hours=aware_hours_ago)
    return post_webhook(
        client,
        {
            **DEMO_WEBHOOK_PAYLOAD,
            "awareness_at": aware.isoformat(),
            "detected_at": (aware - timedelta(minutes=15)).isoformat(),
            **changes,
        },
    )["id"]


def _page(client, incident_id: str) -> str:
    client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    return client.get(f"/incidents/{incident_id}").text


def _line(page: str) -> list[tuple[str, str]]:
    """(state, label) of each point, in the order shown."""
    line = re.search(r'<ol class="line".*?</ol>', page, re.S)
    if line is None:
        return []
    return re.findall(r'<li class="line-([a-z]+)"[^>]*>\s*<strong>([^<]+)</strong>', line.group(0))


def _sent(client, incident_id: str, framework: str, stage: str) -> None:
    compliance = bearer(client, "compliance")
    draft = client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": framework, "stage": stage},
        headers=compliance,
    ).json()
    assert send_draft(client, incident_id, draft["id"], compliance).status_code == 200


def test_every_law_is_on_one_line_in_order_of_time(app_client):
    incident_id = _incident(app_client, aware_hours_ago=1)
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    page = _page(app_client, incident_id)
    assert _line(page) == [
        ("happened", "Became aware"),
        ("happened", "Classified as major"),
        ("now", "Now"),
        ("due", "DORA initial notification"),
        ("due", "GDPR supervisory authority notification"),
        ("provisional", "DORA intermediate report"),
        ("provisional", "DORA final report"),
    ]
    # Read out as a list that marks where the present is.
    assert 'aria-label="Deadlines in order of time"' in page
    assert re.search(r'<li class="line-now" aria-current="time">', page)


def test_a_passed_deadline_stands_before_now(app_client):
    incident_id = _incident(app_client, aware_hours_ago=80)
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    line = _line(_page(app_client, incident_id))
    assert line.index(("overdue", "GDPR supervisory authority notification")) < line.index(("now", "Now"))
    # Classified more than 24 hours after awareness: 4 hours from then (2025/301 Art. 5(2)).
    assert line.index(("due", "DORA initial notification")) > line.index(("now", "Now"))


def test_before_sign_off_every_deadline_is_provisional(app_client):
    incident_id = _incident(app_client, aware_hours_ago=30)
    states = [state for state, label in _line(_page(app_client, incident_id)) if label.startswith("DORA")]
    # Passed, but nobody has confirmed the incident is reportable, so never "overdue".
    assert states and set(states) == {"provisional"}


def test_a_report_counts_as_sent_only_once_a_second_person_checked_it(app_client):
    incident_id = _incident(app_client, aware_hours_ago=1)
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    _sent(app_client, incident_id, "gdpr", "gdpr_article_33")

    page = _page(app_client, incident_id)
    assert ("due", "GDPR supervisory authority notification") in _line(page)
    assert '<span class="line-state">recorded, not checked</span>' in page

    approve_checks(app_client, incident_id)
    line = _line(_page(app_client, incident_id))
    assert line.index(("sent", "GDPR supervisory authority notification")) < line.index(("now", "Now"))


def test_now_is_left_out_once_every_report_is_sent(app_client):
    facts = {
        **DEMO_WEBHOOK_PAYLOAD["facts"],
        **DORA_V2_NOT_MET,
        "critical_services_affected": False,
        "breach_likely_high_risk_to_individuals": False,
    }
    incident_id = _incident(app_client, aware_hours_ago=1, facts=facts)
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    approve_checks(app_client, incident_id)
    _sent(app_client, incident_id, "gdpr", "gdpr_article_33")
    approve_checks(app_client, incident_id)
    assert [state for state, _ in _line(_page(app_client, incident_id)) if state != "sent"] == ["happened"]


def test_no_line_without_a_deadline(app_client):
    resp = app_client.post(
        "/api/incidents", headers=bearer(app_client, "analyst"), json={"title": "No times"}
    )
    assert _line(_page(app_client, resp.json()["id"])) == []
