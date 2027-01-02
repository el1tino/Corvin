"""When a UK firm has to report an operational incident (FCA SUP 15.18.6R(1),
PRA Regulatory Reporting 1.2 and 25.2), and what it is asked to find out.

The rules set no figures: a person judges each threshold. Corvin asks only
about those that bind the firm.
"""

import re
from datetime import UTC, date, datetime

import pytest
from conftest import PASSWORD, USERS, bearer, classify_and_confirm, post_webhook

from app import laws
from app.models import Incident
from app.rules_engine import evaluate_framework
from app.schemas.facts import FACT_FIELDS, deciding_facts
from app.services import rules_service, uk_service

INCIDENT = {"uk_service_disrupted": True, "uk_data_affected": False}
NO_RISK = {"uk_consumer_harm": False, "uk_safety_soundness": False, "uk_market_risk": False}
BANK = {"entity_type": "uk_bank", "member_state": "GB"}
LARGE_BANK = {**BANK, "uk_financial_stability": True}
INSURER = {**BANK, "entity_type": "uk_insurer"}
SMALL_FIRM = {**BANK, "entity_type": "uk_fca_firm"}
EVERYONE = {"uk_consumer_harm", "uk_safety_soundness", "uk_market_risk"}
UK_FACTS = [f.name for f in FACT_FIELDS if f.group == laws.law_name(laws.UK_INCIDENT)]


def _result(facts, profile):
    [ruleset] = rules_service.RULESETS[laws.UK_INCIDENT]
    return evaluate_framework(facts, uk_service.tailored(ruleset, profile))


# --- the rule ---------------------------------------------------------------------


@pytest.mark.parametrize("incident", ["uk_service_disrupted", "uk_data_affected"])
@pytest.mark.parametrize("threshold", sorted(EVERYONE))
def test_an_operational_incident_that_meets_one_threshold_is_reported(incident, threshold):
    facts = {"uk_service_disrupted": False, "uk_data_affected": False, **NO_RISK}
    assert _result({**facts, incident: True, threshold: True}, SMALL_FIRM).result == "reportable"


def test_a_risk_without_an_operational_incident_is_not_reported():
    """A near miss: nobody outside the firm was affected (FG26/3 3.9)."""
    facts = {"uk_service_disrupted": False, "uk_data_affected": False, **NO_RISK, "uk_consumer_harm": True}
    assert _result(facts, BANK).result == "not_reportable"


def test_an_operational_incident_below_every_threshold_is_not_reported():
    found = _result({**INCIDENT, **NO_RISK}, BANK)
    assert found.result == "not_reportable"
    # It fired all the same, so the decision needs a reason and a second
    # person (approval_service.contested_frameworks).
    assert found.fired_rules == ["uk_incident.operational_incident"]


@pytest.mark.parametrize("unknown", ["uk_consumer_harm", "uk_safety_soundness", "uk_market_risk"])
def test_an_unanswered_threshold_leaves_the_decision_open(unknown):
    facts = {**INCIDENT, **{k: v for k, v in NO_RISK.items() if k != unknown}}
    found = _result(facts, BANK)
    assert found.result == "needs_human_input" and found.missing_fields == [unknown]


@pytest.mark.parametrize(
    "profile, fact",
    [(LARGE_BANK, "uk_stability_risk"), (INSURER, "uk_policyholder_risk")],
)
def test_the_pras_own_thresholds_bind_the_firms_they_name(profile, fact):
    """PRA Regulatory Reporting 25.2(1)(a) and (c)."""
    assert fact in _result({**INCIDENT, **NO_RISK}, profile).missing_fields
    assert _result({**INCIDENT, **NO_RISK, fact: True}, profile).result == "reportable"
    # Not asked of another bank: an answer that came with an alert decides nothing.
    other = _result({**INCIDENT, **NO_RISK, fact: True}, BANK)
    assert other.result == "not_reportable"
    assert fact not in " ".join(other.explanations) and len(other.explanations) == 4


def test_the_rules_start_on_18_march_2027():
    [ruleset] = rules_service.RULESETS[laws.UK_INCIDENT]
    assert ruleset.applies_from == date(2027, 3, 18)


# --- who is asked what ---------------------------------------------------------------


@pytest.mark.parametrize(
    "profile, extra",
    [
        (SMALL_FIRM, set()),
        (BANK, set()),
        (LARGE_BANK, {"uk_stability_risk"}),
        (INSURER, {"uk_policyholder_risk"}),
        ({**INSURER, "uk_financial_stability": True}, {"uk_policyholder_risk", "uk_stability_risk"}),
        ({**BANK, "entity_type": "uk_payment_firm"}, {"uk_payments_affected"}),
        ({**SMALL_FIRM, "uk_payment_services": True}, {"uk_payments_affected"}),
        # The PRA's question is not for a firm it does not regulate.
        ({**SMALL_FIRM, "uk_financial_stability": True}, set()),
    ],
)
def test_a_firm_is_asked_only_what_binds_it(profile, extra):
    asked = set(UK_FACTS) - uk_service.not_asked(profile)
    everyone = EVERYONE | {"uk_service_disrupted", "uk_data_affected", "uk_resolved_at"}
    assert asked == everyone | extra


def test_when_it_was_resolved_decides_nothing():
    assert deciding_facts({"uk_resolved_at": "2027-04-01T10:00:00+00:00", **INCIDENT}) == INCIDENT


# --- on the pages ----------------------------------------------------------------------


def _start(client, **settings):
    resp = client.patch("/api/config", json=settings, headers=bearer(client, "admin"))
    assert resp.status_code == 200, resp.text
    client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})


def _names(page):
    return {f.name for f in FACT_FIELDS if f'name="{f.name}"' in page}


def test_a_uk_firm_is_asked_about_uk_law_and_the_gdpr_only(app_client):
    _start(app_client, **BANK)
    incident_id = post_webhook(app_client)["id"]
    asked = {f.name for f in FACT_FIELDS if f.group == "GDPR"} | (set(UK_FACTS) - uk_service.not_asked(BANK))
    for path in ("/incidents/new", f"/incidents/{incident_id}"):
        page = app_client.get(path).text
        assert _names(page) == asked, path
        assert "<legend>NIS2" not in page and "reasonably believe" in page


def test_whose_soundness_is_at_risk_is_asked_once_one_is(app_client):
    """Only that answer tells whether the PRA gets the report."""
    _start(app_client, **BANK)
    own = "uk_own_soundness_at_risk"
    assert f'name="{own}"' not in app_client.get("/incidents/new").text
    form = {"title": "Outage", "uk_service_disrupted": "yes", "uk_safety_soundness": "yes"}
    resp = app_client.post("/incidents/new", data=form, follow_redirects=False)
    url = resp.headers["location"].split("?")[0]
    page = app_client.get(url).text
    assert f'name="{own}"' in page and "The PRA asks about your firm alone" in page
    seen = re.search(r'name="seen" value="([^"]+)"', page).group(1)
    answered = {**form, own: "no", "seen": seen}
    app_client.post(f"{url}/facts", data=answered, follow_redirects=False)
    facts = app_client.get(f"/api{url}", headers=bearer(app_client, "compliance")).json()["facts"]
    assert facts == {"uk_service_disrupted": True, "uk_safety_soundness": True, own: False}


def test_the_stability_question_covers_a_firm_under_an_o_sii(app_client):
    """PRA Regulatory Reporting 25.2(1)(a): "is, or is controlled by, an O-SII"."""
    _start(app_client, **BANK)
    incident_id = post_webhook(app_client)["id"]
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    app_client.post("/login", data={"username": USERS["admin"][0], "password": PASSWORD})
    for path in ("/settings", f"/incidents/{incident_id}"):
        assert "an O-SII, or controlled by one" in app_client.get(path).text.replace("An O", "an O"), path


def test_an_eu_entity_is_not_asked_about_uk_law(app_client):
    _start(app_client, entity_type="credit_institution", member_state="FI", regimes=["dora", "gdpr"])
    for path in ("/incidents/new", f"/incidents/{post_webhook(app_client)['id']}"):
        page = app_client.get(path).text
        ours = {f.name for f in FACT_FIELDS if f.group not in ("FCA/PRA", "MAS", "PDPA")}
        assert _names(page) == ours - {"nis2_trust_services_affected"}  # only if Settings say so
        assert "FCA" not in page and "MAS" not in page


def test_saving_the_form_keeps_facts_it_did_not_ask_about(app_client):
    """An alert, or the time before the entity moved, left facts of another
    country's law. The form does not show their boxes, so it must not clear
    them."""
    _start(app_client, **BANK)
    incident_id = post_webhook(app_client)["id"]
    before = app_client.get(f"/api/incidents/{incident_id}", headers=bearer(app_client, "compliance")).json()
    assert before["facts"]["critical_services_affected"] is True
    app_client.post(f"/incidents/{incident_id}/facts", data={"uk_service_disrupted": "yes"})
    after = app_client.get(f"/api/incidents/{incident_id}", headers=bearer(app_client, "compliance")).json()
    assert after["facts"]["uk_service_disrupted"] is True
    assert after["facts"]["critical_services_affected"] is True
    assert "personal_data_involved" not in after["facts"]  # shown, and left on Unknown


def test_a_decision_is_recorded_under_the_uk_rules(app_client):
    _start(app_client, **BANK)
    facts = {**INCIDENT, **NO_RISK, "uk_consumer_harm": True, "personal_data_involved": False}
    incident_id = post_webhook(app_client, {"title": "App outage", "facts": facts})["id"]
    run = app_client.post(
        f"/api/incidents/{incident_id}/classify", headers=bearer(app_client, "compliance")
    ).json()["latest_classification"]
    assert set(run["results"]) == {"uk_incident", "gdpr"}
    assert run["results"]["uk_incident"]["result"] == "reportable"
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "FCA/PRA" in page and "UK_INCIDENT" not in page and "uk_incident." not in page.split("<form")[0]


def test_the_rules_page_lists_the_uk_rules_for_a_uk_firm(app_client):
    _start(app_client, **BANK)
    page = app_client.get("/rules").text
    assert "18 March 2027" in page and "fca.org.uk" in page and "bankofengland.co.uk" in page
    assert "DORA" not in page


def test_deciding_against_a_report_for_an_operational_incident_needs_a_second_person(app_client):
    """A service was disrupted, and a person judged that no threshold is met:
    the decision that can hide a report gets a reason and a check."""
    _start(app_client, **BANK)
    facts = {**INCIDENT, **NO_RISK, "personal_data_involved": False}
    incident_id = post_webhook(app_client, {"title": "App outage", "facts": facts})["id"]
    headers = bearer(app_client, "compliance")
    run = app_client.post(f"/api/incidents/{incident_id}/classify", headers=headers).json()
    decision = {"classification_run_id": run["latest_classification"]["id"]}
    url = f"/api/incidents/{incident_id}/classify/confirm"
    assert "FCA/PRA keeps its provisional deadlines" in " ".join(
        app_client.get(f"/incidents/{incident_id}").text.split()
    )
    refused = app_client.post(url, json=decision, headers=headers)
    assert refused.status_code == 422 and "FCA/PRA is found not reportable" in refused.text
    decision["reason"] = "Out of service for two minutes at night; nobody reported it."
    assert app_client.post(url, json=decision, headers=headers).status_code == 200
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "the decision that FCA/PRA is not reportable" in page and "UK_INCIDENT" not in page


@pytest.mark.parametrize(
    "detected, early",
    [
        (datetime(2027, 3, 17, 23, 59, tzinfo=UTC), {"uk_incident": "18 March 2027"}),
        (datetime(2027, 3, 18, tzinfo=UTC), {}),
    ],
)
def test_the_rules_can_be_tried_before_they_start(detected, early):
    assert rules_service.not_started(Incident(detected_at=detected), BANK) == early
    eu = {"entity_type": "credit_institution", "member_state": "FI", "regimes": ["dora", "gdpr"]}
    assert rules_service.not_started(Incident(detected_at=detected), eu) == {}


def test_an_incident_from_before_the_start_date_says_so(app_client):
    _start(app_client, **BANK)
    alert = {"title": "App outage", "detected_at": "2026-12-01T10:00:00+00:00"}
    page = app_client.get(f"/incidents/{post_webhook(app_client, alert)['id']}").text
    assert "from before 18 March 2027, when the FCA/PRA rules in Corvin start" in " ".join(page.split())
