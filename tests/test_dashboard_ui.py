"""The server-rendered dashboard, driven through the HTML forms a human
actually submits (cookie auth), covering the same walkthrough as the JSON
API test plus the dashboard-only flows: login errors, facts editing,
recording a submission, closing, logout."""

import re
from dataclasses import replace

from conftest import PASSWORD, USERS, bearer

from app.api.incident_view import Asked
from app.api.routes_dashboard import templates
from app.schemas.facts import FACT_FIELDS

# A UK firm's own questions are in test_uk_rules.py, a trust service
# provider's in test_nis2_trust_services.py.
EU_FIELDS = [
    f
    for f in FACT_FIELDS
    if f.group not in ("FCA/PRA", "MAS", "PDPA") and f.name != "nis2_trust_services_affected"
]
ASKED = {f.name: f for f in FACT_FIELDS}


def login(client, role="compliance"):
    resp = client.post(
        "/login", data={"username": USERS[role][0], "password": PASSWORD}, follow_redirects=False
    )
    assert resp.status_code == 303 and resp.headers["location"] == "/dashboard"
    assert "corvin_session" in resp.cookies


def test_unauthenticated_pages_redirect_to_login(app_client):
    for path in ("/", "/dashboard", "/incidents/new", "/incidents/abc"):
        resp = app_client.get(path, follow_redirects=False)
        assert resp.status_code == 303
    assert app_client.get("/dashboard", follow_redirects=False).headers["location"] == "/login"


def test_bad_login_shows_error(app_client):
    resp = app_client.post("/login", data={"username": "x@y.z", "password": "no"}, follow_redirects=False)
    assert resp.status_code == 303 and "err=" in resp.headers["location"]
    assert "Incorrect email or password" in app_client.get(resp.headers["location"]).text


# As the facts form posts them: yes/no questions are Unknown/Yes/No selects.
# Critical services plus two DORA thresholds (clients > 10%, critical-function
# downtime > 2 hours): a major incident under DORA ruleset v2.
MAJOR_FORM_FACTS = {
    "critical_services_affected": "yes",
    "malicious_unauthorised_access": "no",
    "downtime_minutes": "400",
    "downtime_affects_critical_functions": "yes",
    "affected_clients_pct": "12.5",
    "member_states_affected_count": "1",
    "economic_impact_amount_eur": "20000",
}


def test_digital_providers_are_told_of_their_own_nis2_limits(app_client):
    """Implementing Regulation 2024/2690, Articles 3 to 14. Corvin does not
    check them, so the question says who has them and what counts."""
    login(app_client)
    page = app_client.get("/incidents/new").text
    [hint] = re.findall(
        r'<label for="severe_operational_disruption">.*?<details class="field-msg">(.*?)</details>',
        page,
        re.S,
    )
    text = " ".join(re.sub(r"<[^>]+>", " ", hint).split())
    for said in (
        "2024/2690",
        "cloud",
        "more than 30 minutes",
        "Planned maintenance that goes to plan does not count",
        "goes beyond the plan",
        "Corvin does not check these limits",
    ):
        assert said in text, said


def test_fact_form_keeps_unknown_answers_unknown(app_client):
    """A yes/no fact left on "Unknown" must stay missing, not become "No":
    the engine can only ask for an answer it knows it does not have."""
    login(app_client)
    page = app_client.get("/incidents/new").text
    for f in EU_FIELDS:
        assert f'name="{f.name}"' in page, f.name
        if f.kind == "yesno":
            select = re.search(
                rf'<select id="{f.name}" name="{f.name}"[^>]*>(.*?)</select>', page, re.S
            ).group(1)
            assert re.search(r'<option value="" selected>Unknown</option>', select), f.name
        assert f.advice in page, f.name

    resp = app_client.post(
        "/incidents/new",
        data={
            "title": "Half-known outage",
            "critical_services_affected": "yes",
            "reputational_impact": "no",
            "malicious_unauthorised_access": "",
        },
        follow_redirects=False,
    )
    incident_id = resp.headers["location"].split("/")[-1].split("?")[0]
    facts = app_client.get(f"/api/incidents/{incident_id}", headers=bearer(app_client, "analyst")).json()[
        "facts"
    ]
    assert facts == {"critical_services_affected": True, "reputational_impact": False}

    # The edit form shows the stored answers, including the unknown ones.
    page = app_client.get(f"/incidents/{incident_id}").text
    assert all(f.advice in page for f in EU_FIELDS)
    select = re.search(r'<select id="edit-reputational_impact".*?</select>', page, re.S).group(0)
    assert '<option value="no" selected>No</option>' in select
    select = re.search(r'<select id="edit-malicious_unauthorised_access".*?</select>', page, re.S).group(0)
    assert '<option value="" selected>Unknown</option>' in select


def test_advice_is_tied_to_its_box_for_every_kind_of_question():
    """What to know before answering reaches everyone, also through a screen
    reader, whatever kind of box the answer goes in."""
    fields = [replace(f, advice=f"What to know about {f.name}.") for f in FACT_FIELDS]
    form = templates.env.from_string(
        '{% from "_fact_fields.html" import fact_inputs %}{{ fact_inputs({}, "UTC", asked, "edit-") }}'
    ).render(asked=[Asked("DORA", "dora", False, tuple(fields))])
    missing = []
    for f in fields:
        tied = re.search(rf'<[^>]* id="edit-{f.name}"[^>]* aria-describedby="([^"]*)"', form)
        shown = f'id="edit-{f.name}-help">{f.advice}</p>' in form
        if not (shown and tied and f"edit-{f.name}-help" in tied[1].split()):
            missing.append((f.kind, f.name))
    assert not missing


def test_a_break_in_counts_even_if_no_data_loss_is_known():
    """ESA Q&A 2026_7779 (2 October 2026): any successful, malicious and
    unauthorised access counts. Asking for one "that may result in data
    losses" invited a No, and with it a wrong "not major"."""
    fact = ASKED["malicious_unauthorised_access"]
    assert "data loss" not in fact.label
    assert "Answer Yes even if no data loss is known." in fact.advice


def test_a_customer_fooled_by_phishing_is_not_a_break_in():
    """ESA Q&A 2025_7613 (6 February 2026): phishing in a customer's private
    sphere that leaves the entity's services alone is no DORA incident."""
    advice = ASKED["malicious_unauthorised_access"].advice
    assert "phishing in their own email does not count, unless your services were affected" in advice


def test_the_gdpr_questions_ask_what_the_law_asks():
    """A breach, by accident too (GDPR Article 4(12)), and a report unless a
    risk is unlikely (Article 33(1))."""
    breach, risk, high = (
        ASKED[name]
        for name in (
            "personal_data_involved",
            "breach_likely_risk_to_individuals",
            "breach_likely_high_risk_to_individuals",
        )
    )
    assert breach.label == "Personal data breach"
    for case in ("lost", "destroyed", "changed", "out of reach", "without permission", "by accident"):
        assert case in breach.advice
    assert "Likely" not in risk.label and "No only if a risk is unlikely" in risk.advice
    assert "Likely high risk" in high.label


def test_staff_time_counts_as_a_cost():
    """ESA Q&A 2025_7439 (14 November 2025): working time clearly spent on
    the incident counts, with or without paid overtime."""
    advice = ASKED["economic_impact_amount_eur"].advice
    assert "staff time clearly spent on the incident, even without paid overtime" in advice


def test_full_walkthrough_through_the_html_forms(app_client):
    login(app_client)
    assert "No incidents yet" in app_client.get("/dashboard").text

    resp = app_client.post(
        "/incidents/new",
        data={
            "title": "Ransomware on file server",
            "description": "Encrypted shares detected overnight",
            "detected_at": "2026-04-01T02:00",
            "awareness_at": "2026-04-01T02:30",
            **MAJOR_FORM_FACTS,
        },
        follow_redirects=False,
    )
    assert resp.status_code == 303
    incident_id = resp.headers["location"].split("/")[-1].split("?")[0]
    url = f"/incidents/{incident_id}"

    page = app_client.get(url).text
    assert "Ransomware on file server" in page
    assert "12.5" in page and "No classification run yet" in page

    app_client.post(f"{url}/classify", follow_redirects=False)
    page = app_client.get(url).text
    assert "Confirm this classification as " in page
    run_id = re.search(r'name="run_id" value="([^"]+)"', page).group(1)

    # Editing facts invalidates the pending run.
    resp = app_client.post(
        f"{url}/facts",
        data={
            **MAJOR_FORM_FACTS,
            "downtime_minutes": "500",
            "awareness_at": "2026-04-01T02:30",
        },
        follow_redirects=False,
    )
    assert "Facts%20updated" in resp.headers["location"]
    resp = app_client.post(f"{url}/confirm", data={"run_id": run_id}, follow_redirects=False)
    assert "err=" in resp.headers["location"]

    app_client.post(f"{url}/classify", follow_redirects=False)
    run_id = re.search(r'name="run_id" value="([^"]+)"', app_client.get(url).text).group(1)
    resp = app_client.post(f"{url}/confirm", data={"run_id": run_id}, follow_redirects=False)
    assert "confirmed%20by" in resp.headers["location"]

    page = app_client.get(url).text
    assert "Deadline clocks" in page and "Initial notification" in page
    assert "Europe/Brussels" in page  # times rendered in the configured zone

    resp = app_client.post(
        f"{url}/drafts", data={"framework": "dora", "stage": "dora_initial"}, follow_redirects=False
    )
    assert "Draft%20generated" in resp.headers["location"]
    page = app_client.get(url).text
    draft_id = re.search(r"/drafts/([0-9a-f-]+)/edit", page).group(1)

    resp = app_client.post(
        f"{url}/drafts/{draft_id}/edit",
        data={"content": "# Edited\n\nNo placeholders left."},
        follow_redirects=False,
    )
    assert "Draft%20updated" in resp.headers["location"]
    assert "open placeholder" not in app_client.get(url).text

    resp = app_client.post(f"{url}/drafts/{draft_id}/export", data={"fmt": "pdf"})
    assert resp.status_code == 200 and resp.content[:5] == b"%PDF-"

    resp = app_client.post(f"{url}/drafts/{draft_id}/approve", follow_redirects=False)
    assert "Text%20approved" in resp.headers["location"]
    sent_file = re.search(r'name="sent_file" value="([0-9a-f]{64})"', app_client.get(url).text).group(1)
    resp = app_client.post(
        f"{url}/drafts/{draft_id}/submitted",
        data={"sent_file": sent_file, "authority_reference": "FIN-FSA-2026-0007"},
        follow_redirects=False,
    )
    assert "Recorded%20as%20sent." in resp.headers["location"]
    page = app_client.get(url).text
    assert "Record as sent" not in page and "FIN-FSA-2026-0007" in page
    # A second person checks that it reached the authority (C6).
    assert "recorded, not checked" in page
    check_id = re.search(r"/approvals/([0-9a-f-]+)/emergency", page).group(1)
    login(app_client, "admin")
    resp = app_client.post(f"{url}/approvals/{check_id}/approve", data={"note": ""}, follow_redirects=False)
    assert "Decision%20checked" in resp.headers["location"]
    assert "recorded, not checked" not in app_client.get(url).text
    login(app_client, "compliance")

    # Later DORA reports are still due, so a plain close is refused (C4) and
    # only a compliance user's exception closes it.
    resp = app_client.post(f"{url}/close", follow_redirects=False)
    assert "open%20statutory%20deadlines" in resp.headers["location"]
    resp = app_client.post(
        f"{url}/close",
        data={
            "root_cause": "software_fault",
            "exception": "reported_outside_corvin",
            "justification": "Later reports go through the authority portal directly.",
        },
        follow_redirects=False,
    )
    assert "closed%20with%20an%20exception" in resp.headers["location"]
    # A closed incident leaves the default (open) view and lives under Closed
    # and, with its deadlines still live, on the exceptions register.
    assert "Ransomware on file server" not in app_client.get("/dashboard").text
    assert "Ransomware on file server" in app_client.get("/dashboard?view=closed").text
    assert "Ransomware on file server" in app_client.get("/dashboard?view=exceptions").text

    resp = app_client.post("/logout", follow_redirects=False)
    assert resp.headers["location"] == "/login"
    assert app_client.get("/dashboard", follow_redirects=False).status_code == 303


def test_missing_incident_and_draft_redirect_with_error(app_client):
    login(app_client, "analyst")
    resp = app_client.get("/incidents/does-not-exist", follow_redirects=False)
    assert resp.headers["location"].startswith("/dashboard?err=")
    resp = app_client.post("/incidents/x/drafts/y/edit", data={"content": "z"}, follow_redirects=False)
    assert "err=" in resp.headers["location"]
    resp = app_client.post(
        "/incidents/x/drafts", data={"framework": "dora", "stage": "dora_initial"}, follow_redirects=False
    )
    assert "err=" in resp.headers["location"]


def test_deadline_tables_fit_a_phone(app_client):
    # Four columns plus the weekend-rule notes are wider than a phone: there
    # the rows stack, each cell under its label, and a table that is still
    # too wide scrolls inside its card instead of widening the page.
    from conftest import classify_and_confirm, post_webhook

    incident = post_webhook(app_client)
    classify_and_confirm(app_client, incident["id"], bearer(app_client, "compliance"))
    login(app_client)
    html = app_client.get(f"/incidents/{incident['id']}").text
    tables = re.findall(r'<table class="stack-table clock-table">.*?</table>', html, re.S)
    wrapped = re.findall(r'<div class="table-wrap">\s*<table class="stack-table clock-table">', html)
    assert tables and len(wrapped) == len(tables)
    for table in tables:
        cells = re.findall(r"<td[^>]*>", table)
        assert cells and all("data-label=" in cell for cell in cells)
