"""The incident page opens with what is due next, what that is based on and
what is missing (brief section 9, Interface)."""

import re
from datetime import UTC, datetime, timedelta

import pytest
from conftest import PASSWORD, USERS, approve_checks, bearer, classify_and_confirm, send_draft

from app.api.incident_view import fact_value
from app.services.dora_form_service import DoraForm

MAJOR = {
    "critical_services_affected": True,
    "malicious_unauthorised_access": True,
    "personal_data_involved": False,
}


@pytest.fixture
def client(app_client):
    app_client.put(
        "/api/config",
        headers=bearer(app_client, "admin"),
        json={
            "entity_type": "credit_institution",
            "member_state": "FI",
            "regimes": ["dora", "gdpr"],
            "default_timezone": "Europe/Helsinki",
        },
    )
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    return app_client


def _create(client, *, facts=None, aware_hours_ago=2.0):
    body = {"title": "Next step", "facts": facts or {}}
    if aware_hours_ago is not None:
        body["awareness_at"] = (datetime.now(UTC) - timedelta(hours=aware_hours_ago)).isoformat()
    resp = client.post("/api/incidents", headers=bearer(client, "analyst"), json=body)
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


def _panel(client, incident_id):
    """The panel's HTML, and its text."""
    page = client.get(f"/incidents/{incident_id}").text
    html = re.search(r'<section class="next-step.*?</section>', page, re.S).group(0)
    # Every link in it leads to something on the page.
    for target in re.findall(r'href="#([^"]+)"', html):
        assert f'id="{target}"' in page, target
    return html, re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html)).strip()


def test_a_new_incident_asks_for_a_classification_and_counts_provisionally(client):
    html, text = _panel(client, _create(client))
    assert 'href="#classification"' in html and "Run classification" in text
    assert "DORA initial notification" in text and "Provisional" in text
    assert "24 hours from awareness" in text
    assert "UTC" in text and ("EET" in text or "EEST" in text)
    assert "Facts about the incident: none are recorded yet" in text


def test_without_an_awareness_time_it_says_so_first(client):
    incident_id = _create(client, aware_hours_ago=None)
    html, text = _panel(client, incident_id)
    assert "The awareness time: without it no deadline can be worked out" in text
    assert 'href="#times"' in html
    # ...and the page has the form that sets it.
    page = client.get(f"/incidents/{incident_id}").text
    assert f'action="/incidents/{incident_id}/awareness"' in page
    aware = (datetime.now(UTC) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M")
    resp = client.post(
        f"/incidents/{incident_id}/awareness",
        data={"awareness_at": aware, "time_zone": "UTC"},
        follow_redirects=False,
    )
    assert "err=" not in resp.headers["location"]
    assert "The awareness time" not in _panel(client, incident_id)[1]


def test_unknown_facts_are_named_for_the_regime_they_decide(client):
    incident_id = _create(client, facts={"critical_services_affected": True})
    client.post(f"/api/incidents/{incident_id}/classify", headers=bearer(client, "analyst"))
    _, text = _panel(client, incident_id)
    assert "Confirm classification" in text
    assert "Facts that decide GDPR: Personal data breach" in text
    assert re.search(r"Facts that decide DORA: .+ and \d+ more", text)


def test_a_confirmed_incident_shows_the_statutory_deadline_its_basis_and_the_draft_gaps(client, monkeypatch):
    incident_id = _create(client, facts=MAJOR)
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    html, text = _panel(client, incident_id)
    assert "Draft DORA initial notification" in text and 'href="#drafts"' in html
    assert "Statutory" in text and "Provisional" not in text
    assert "in 3h 59m" in text or "in 4h" in text
    assert "classified as major" in text and "Article 5(1)(a)" in text

    draft = client.post(
        f"/api/incidents/{incident_id}/drafts",
        headers=bearer(client, "compliance"),
        json={"framework": "dora", "stage": "dora_initial"},
    ).json()
    html, text = _panel(client, incident_id)
    assert "Approve DORA initial notification" in text
    # The gaps are on the official form, where every later report finds them too.
    assert re.search(r"On the DORA form: \d+ answers", text) and 'href="#dora-form"' in html
    # Once that is complete, what is still open in the draft itself.
    monkeypatch.setattr(DoraForm, "missing", lambda *_: [])
    html, text = _panel(client, incident_id)
    name = draft["placeholders"][0].removeprefix("[PLACEHOLDER: ").removesuffix("]")
    assert f"In the draft: {name}" in text and f'href="#draft-{draft["id"]}"' in html


def test_a_passed_deadline_is_called_overdue(client):
    from app.database import get_session_factory
    from app.models import Incident
    from app.services import next_step_service, profile_service

    incident_id = _create(client, facts=MAJOR)
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    with get_session_factory()() as db:
        incident = db.get(Incident, incident_id)
        profile = profile_service.governing(db, incident)
        step = next_step_service.for_incident(incident, datetime.now(UTC) + timedelta(hours=5), profile)
    assert step.state == next_step_service.OVERDUE
    assert step.milestone == "DORA initial notification" and step.action.tone == "urgent"


def test_a_later_report_is_not_said_to_run_from_the_classification(client):
    compliance = bearer(client, "compliance")
    incident_id = _create(client, facts=MAJOR)
    classify_and_confirm(client, incident_id, compliance)
    _, text = _panel(client, incident_id)
    assert "Runs from classified as major at" in text
    draft = client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "dora", "stage": "dora_initial"},
        headers=compliance,
    ).json()
    assert send_draft(client, incident_id, draft["id"], compliance).status_code == 200
    approve_checks(client, incident_id)
    _, text = _panel(client, incident_id)
    assert re.search(
        r"Runs from 20\d\d-\S+ \S+ \S+\. 72 hours from the initial notification actually sent", text
    )


def test_nothing_to_notify_leads_to_closing_the_incident(client):
    facts = {
        "critical_services_affected": False,
        "malicious_unauthorised_access": False,
        "personal_data_involved": False,
    }
    incident_id = _create(client, facts=facts)
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    html, text = _panel(client, incident_id)
    assert "Nothing to notify" in text and 'href="#closing"' in html
    assert "No deadline is open" in text
    client.post(f"/incidents/{incident_id}/close", data={"root_cause": "software_fault"})
    html, text = _panel(client, incident_id)
    assert "Closed" in text and "Still missing" not in text


def test_the_next_step_agrees_with_the_dashboard(client):
    incident_id = _create(client, facts=MAJOR)
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    assert f'href="/incidents/{incident_id}#drafts"' in client.get("/dashboard").text


def test_facts_read_like_the_form_and_list_what_is_unknown(client):
    incident_id = _create(client, facts={**MAJOR, "affected_clients_pct": 12.5})
    page = client.get(f"/incidents/{incident_id}").text
    shown = page.split('id="facts"')[1].split("Edit facts and times")[0]
    assert shown.count("<details open>") == 1  # what is known, until someone has confirmed what it means
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", shown))
    assert "Successful, malicious and unauthorised access" in text and "Yes" in text and "No" in text
    assert "12.5" in text and "True" not in text and "affected clients pct" not in text
    assert re.search(r"\d+ not known yet", text)


def test_rule_results_are_words_not_brackets(client):
    incident_id = _create(client, facts=MAJOR)
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    page = client.get(f"/incidents/{incident_id}").text
    assert "[MET]" not in page and "[NOT MET]" not in page and "[UNKNOWN]" not in page
    section = page.split('id="classification"')[1].split("</section>")[0]
    assert re.search(r">\s*Met\s*<", section) and "(dora." not in section


def test_after_an_action_the_page_returns_to_its_section(client):
    incident_id = _create(client, facts=MAJOR)
    resp = client.post(f"/incidents/{incident_id}/classify", follow_redirects=False)
    path, _, fragment = resp.headers["location"].partition("#")
    assert fragment == "classification" and "msg=" in path


def test_facts_of_a_regime_that_does_not_apply_are_folded_away_but_kept(client):
    incident_id = _create(client, facts={**MAJOR, "severe_operational_disruption": True})
    page = client.get(f"/incidents/{incident_id}").text
    form = page.split(f'action="/incidents/{incident_id}/facts"')[1].split("</form>")[0]
    folded = re.search(r"<details[^>]*>\s*<summary>NIS2.*?</fieldset>\n</details>", form, re.S)
    assert folded and 'name="severe_operational_disruption"' in folded.group(0)
    assert not re.search(r"<summary>(DORA|GDPR)", form)


def test_closing_without_a_classification_says_what_that_means(client):
    page = client.get(f"/incidents/{_create(client, facts=MAJOR)}").text
    closing = page.split('id="closing"')[1].split("</section>")[0]
    assert (
        "Nobody has confirmed a classification" in closing and "No statutory deadline is open" not in closing
    )


@pytest.mark.parametrize(
    ("value", "kind", "shown"),
    [
        (150000.0, "number", "150\u00a0000"),
        (1250000.5, "number", "1\u00a0250\u00a0000.5"),
        (8600, "number", "8\u00a0600"),
        (45, "number", "45"),
        (12.0, "percent", "12%"),
        (0.0, "percent", "0%"),
        (12.5, "percent", "12.5%"),
        (True, "yesno", "Yes"),
    ],
)
def test_facts_are_shown_as_people_write_numbers(value, kind, shown):
    assert fact_value(value, kind, "UTC") == shown


def test_a_reportable_incident_without_an_awareness_time_cannot_be_closed(client):
    """No deadline can be worked out, which is not the same as none being open."""
    incident_id = _create(client, facts=MAJOR, aware_hours_ago=None)
    compliance = bearer(client, "compliance")
    classify_and_confirm(client, incident_id, compliance)

    text = _panel(client, incident_id)[1]
    assert "Set the awareness time" in text and "No deadline is open" not in text
    page = client.get(f"/incidents/{incident_id}").text
    assert "No statutory deadline is open" not in page and "None after awareness" not in page
    closing = page.split('id="closing"')[1].split("</section>")[0]
    assert "awareness time" in closing and "<form" not in closing

    url = f"/api/incidents/{incident_id}/close"
    for extra in ({}, {"exception": "reported_elsewhere", "justification": "Handled by the parent company."}):
        refused = client.post(url, json={"root_cause": "failed_change", **extra}, headers=compliance)
        assert refused.status_code == 409, refused.text
        assert "awareness time" in refused.json()["detail"]["message"]
    back = client.post(
        f"/incidents/{incident_id}/close", data={"root_cause": "failed_change"}, follow_redirects=False
    )
    assert "err=" in back.headers["location"] and "awareness" in back.headers["location"]

    # With the time given, the deadlines appear and the usual rule applies.
    aware = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    client.post(f"/api/incidents/{incident_id}/awareness", json={"awareness_at": aware}, headers=compliance)
    refused = client.post(url, json={"root_cause": "failed_change"}, headers=compliance)
    assert refused.status_code == 409 and len(refused.json()["detail"]["open_deadlines"]) == 3
