"""Singapore as a country: its firm types and the laws they bring.

- A firm MAS regulates reports incidents to MAS under the notice for its kind
  of firm (banks: FSM-N05), and personal data breaches under the PDPA.
- A firm MAS does not regulate has the PDPA only.
- A kind of firm can be chosen once its notice has been read. Until the last
  of Singapore's steps is in, none can.
"""

from datetime import UTC, datetime

import pytest
from conftest import PASSWORD, USERS, approve_checks, bearer, classify_and_confirm, post_webhook

from app import laws
from app.clocks.start_dates import legal_day
from app.schemas.config import ENTITY_TYPES
from app.services import applicability_service, profile_service
from app.services.applicability_service import assess
from app.services.working_day_service import weekend_rule

SG_BANK = {"entity_type": "sg_bank", "member_state": "SG"}
FI_BANK = {"entity_type": "credit_institution", "member_state": "FI", "regimes": ["dora", "gdpr"]}


def _put(client, role="admin", **values):
    return client.patch("/api/config", json=values, headers=bearer(client, role))


def _sign_in(client, role="admin"):
    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})


# --- not yet -----------------------------------------------------------------------


def test_singapore_cannot_be_chosen_before_its_steps_are_in(app_client):
    resp = _put(app_client, **SG_BANK)
    assert resp.status_code == 422 and "unknown entity type" in resp.text
    _sign_in(app_client)
    page = app_client.get("/settings").text
    assert "Singapore" not in page and "MAS" not in page and 'name="sg_' not in page


@pytest.mark.parametrize("law", [laws.MAS_INCIDENT, laws.PDPA])
def test_nobody_can_take_singapores_laws_before_then_either(app_client, law):
    resp = _put(app_client, **(FI_BANK | {"regimes": ["dora", law]}))
    assert resp.status_code == 422 and "only to Singapore firms" in resp.text


# --- which laws --------------------------------------------------------------------


def test_a_bank_in_singapore_is_under_mas_and_the_pdpa_only(singapore):
    a = assess(entity_type="sg_bank", regimes=[], nis2_override_reason="")
    assert a.configured and a.warning is None
    assert list(a.frameworks) == ["mas_incident", "pdpa"]
    assert a.applies("mas_incident") and a.applies("pdpa")
    assert "FSM-N05" in a.frameworks["mas_incident"].reason
    assert not any(a.applies(law) for law in ("dora", "nis2", "gdpr", "uk_incident"))


def test_a_firm_mas_does_not_regulate_has_only_the_pdpa(singapore):
    a = assess(entity_type="sg_other", regimes=[], nis2_override_reason="")
    assert not a.applies("mas_incident") and a.applies("pdpa")
    assert "not regulated by MAS" in a.frameworks["mas_incident"].label


@pytest.mark.parametrize("entity_type", [*ENTITY_TYPES, *laws.UK_FIRMS, ""])
def test_no_other_entity_hears_of_singapores_laws(singapore, entity_type):
    a = assess(entity_type=entity_type, regimes=["dora", "nis2", "gdpr"], nis2_override_reason="")
    assert not {"mas_incident", "pdpa"} & set(a.frameworks)
    assert not a.applies("mas_incident") and not a.applies("pdpa")


def test_what_the_laws_are_called():
    assert laws.law_name("mas_incident") == "MAS" and laws.law_name("pdpa") == "PDPA"


def test_the_day_is_singapores_own():
    """17:00 in London is the next day in Singapore."""
    assert legal_day(datetime(2026, 3, 1, 17, tzinfo=UTC), "SG").isoformat() == "2026-03-02"
    assert "SG" in (weekend_rule("SG", "credit_institution", False).unavailable_reason or "")


# --- settings ----------------------------------------------------------------------


def test_choosing_a_singapore_firm_type_brings_its_laws_and_country(singapore, app_client):
    resp = _put(app_client, entity_type="sg_bank")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["member_state"] == "SG" and body["regimes"] == ["mas_incident", "pdpa"]
    assert list(body["applicability"]["frameworks"]) == ["mas_incident", "pdpa"]


@pytest.mark.parametrize(
    "values, words",
    [
        ({"entity_type": "sg_bank", "member_state": "FI"}, "SG as the country"),
        ({"entity_type": "sg_bank", "member_state": "GB"}, "SG as the country"),
        ({"entity_type": "uk_bank", "member_state": "SG"}, "GB as the country"),
        ({"entity_type": "credit_institution", "member_state": "SG"}, "a Singapore firm type"),
        ({"member_state": "SG"}, "a Singapore firm type"),
        ({**SG_BANK, "regimes": ["gdpr"]}, "follow from the firm type"),
        ({"entity_type": "other", "regimes": ["mas_incident"]}, "only to Singapore firms"),
        ({"entity_type": "other", "regimes": ["pdpa", "gdpr"]}, "only to Singapore firms"),
        ({"entity_type": "other", "regimes": ["uk_incident"]}, "only to UK firms"),
    ],
)
def test_country_type_and_laws_have_to_agree(singapore, app_client, values, words):
    resp = _put(app_client, **values)
    assert resp.status_code == 422 and words in resp.text, resp.text


@pytest.mark.parametrize("before", [FI_BANK, {"entity_type": "uk_bank", "member_state": "GB"}])
def test_moving_to_singapore_is_held_for_a_second_person(singapore, app_client, before):
    assert _put(app_client, **before).status_code == 200
    assert _put(app_client, **SG_BANK).status_code == 422  # no reason given
    resp = _put(app_client, **SG_BANK, reason="The bank moved its seat to Singapore")
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert (body["entity_type"], body["member_state"]) == (before["entity_type"], before["member_state"])
    [check] = body["held_changes"]
    assert "GDPR would stop applying" in str(check)


def test_what_mas_wants_to_know_of_the_firm_is_a_setting(singapore, app_client):
    resp = _put(app_client, **SG_BANK, sg_fi_code=" 7171 ", sg_review_officer="Lim Wei,\n6225 5577")
    assert resp.status_code == 200, resp.text
    assert resp.json()["sg_fi_code"] == "7171"
    assert resp.json()["sg_review_officer"] == "Lim Wei, 6225 5577"


# --- the page ----------------------------------------------------------------------


def test_the_settings_page_shows_a_singapore_firm_its_own_choices(singapore, app_client):
    _sign_in(app_client)
    page = app_client.get("/settings").text
    assert '<optgroup label="Singapore">' in page and "set the country below to SG" in page
    form = {
        "entity_type": "sg_bank",
        "member_state": "sg",
        "regimes": ["dora", "nis2", "gdpr"],  # left ticked from before
        "default_timezone": "Asia/Singapore",
        "sg_fi_code": "7171",
        "sg_review_officer": "Lim Wei, 6225 5577",
        "uk_contact_role": "Head of Technology Risk",
        "mas_incident_reference_optional": "true",
    }
    resp = app_client.post("/settings", data=form, follow_redirects=False)
    assert resp.status_code == 303, resp.text
    page = app_client.get("/settings").text
    for value in ("7171", "Lim Wei, 6225 5577", "Head of Technology Risk"):
        assert f'value="{value}"' in page
    assert applicability_service.entity_type_label("sg_bank") in page
    body = app_client.get("/api/config", headers=bearer(app_client, "admin")).json()
    assert body["regimes"] == ["mas_incident", "pdpa"] and body["mas_incident_reference_optional"] is True


# --- incidents and their profile -----------------------------------------------------


def test_a_singapore_profile_has_no_other_countrys_questions(singapore):
    sg = profile_service.fields({**SG_BANK, "uk_payment_services": True, "nis2_identified_entity": True})
    assert sg == {
        "entity_type": "sg_bank",
        "member_state": "SG",
        "nis2_identified_entity": False,
        "regimes": ["mas_incident", "pdpa"],
        "nis2_override_reason": "",
    }
    assert profile_service.describe(sg) == "Bank in Singapore; SG; MAS, PDPA"


def test_a_confirmed_profile_can_be_corrected_to_a_singapore_firm_by_two_people(singapore, app_client):
    _put(app_client, **FI_BANK)
    compliance = bearer(app_client, "compliance")
    incident_id = post_webhook(app_client)["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    url, reason = f"/api/incidents/{incident_id}/profile", "The incident happened at the Singapore bank"
    assert (
        "SG"
        in app_client.post(url, json={"reason": reason, "entity_type": "sg_bank"}, headers=compliance).text
    )
    resp = app_client.post(url, json={"reason": reason, **SG_BANK}, headers=compliance)
    assert resp.status_code == 202, resp.text
    body = approve_checks(app_client, incident_id)
    assert body["regulatory_profile"]["regimes"] == ["mas_incident", "pdpa"]
