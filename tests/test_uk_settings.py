"""The United Kingdom as a country: UK firm types and the laws they bring.

- A UK firm reports operational incidents to the FCA and the PRA (FCA SUP
  15.18, PRA Regulatory Reporting 25) and personal data breaches under the UK
  GDPR. DORA and NIS2 are EU law and do not apply to it.
- The UK firm type is the switch. An entity with any other type keeps the laws
  it had, whatever its country says.
"""

from datetime import UTC, datetime

import pytest
from conftest import PASSWORD, USERS, approve_checks, bearer, classify_and_confirm, post_webhook
from sqlalchemy import select

from app import laws
from app.clocks.start_dates import legal_day
from app.models import CustomerConfig
from app.models.customer_config import SINGLETON_ID
from app.schemas.config import ENTITY_TYPES
from app.services import applicability_service, profile_service
from app.services.applicability_service import assess
from app.services.working_day_service import weekend_rule

UK_BANK = {"entity_type": "uk_bank", "member_state": "GB"}
FI_BANK = {"entity_type": "credit_institution", "member_state": "FI", "regimes": ["dora", "gdpr"]}


@pytest.fixture()
def uk_open(monkeypatch):
    monkeypatch.setattr(laws, "UK_OPEN", True)


def _put(client, role="admin", **values):
    return client.patch("/api/config", json=values, headers=bearer(client, role))


def _sign_in(client, role="admin"):
    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})


# --- which laws ------------------------------------------------------------------


@pytest.mark.parametrize("firm", [key for key, firm in laws.UK_FIRMS.items() if firm.report])
def test_a_uk_firm_is_assessed_under_uk_law_only(firm):
    a = assess(entity_type=firm, regimes=[], nis2_override_reason="")
    assert a.configured and a.warning is None
    assert list(a.frameworks) == ["uk_incident", "gdpr"]
    assert a.applies("uk_incident") and a.applies("gdpr")
    assert not a.applies("dora") and not a.applies("nis2")


def test_a_firm_no_uk_regulator_authorises_has_only_the_gdpr():
    a = assess(entity_type="uk_other", regimes=[], nis2_override_reason="")
    assert not a.applies("uk_incident") and a.applies("gdpr")
    assert "SUP 15.18.1R" in a.frameworks["uk_incident"].reason


@pytest.mark.parametrize("entity_type", [*ENTITY_TYPES, ""])
def test_no_other_entity_hears_of_uk_law(entity_type):
    a = assess(entity_type=entity_type, regimes=["dora", "nis2", "gdpr"], nis2_override_reason="")
    assert list(a.frameworks) == ["dora", "nis2", "gdpr"]
    assert not a.applies("uk_incident")


# SUP 15.18.3R names the firms that send the detailed report, among them every
# payment service provider; the PRA's rule is Regulatory Reporting 25.1.
@pytest.mark.parametrize(
    "firm, payments, report, regulators",
    [
        ("uk_bank", False, "detailed", "the FCA and the PRA"),
        ("uk_insurer", False, "detailed", "the FCA and the PRA"),
        ("uk_payment_firm", False, "detailed", "the FCA"),
        ("uk_enhanced_firm", False, "detailed", "the FCA"),
        ("uk_fca_firm", False, "short", "the FCA"),
        ("uk_fca_firm", True, "detailed", "the FCA"),
        ("uk_other", True, None, ""),
        ("credit_institution", True, None, ""),
    ],
)
def test_who_sends_which_report_to_whom(firm, payments, report, regulators):
    profile = {"entity_type": firm, "uk_payment_services": payments}
    assert laws.report_kind(profile) == report
    assert laws.regulators(firm) == regulators


def test_a_payment_firm_always_provides_payment_services():
    assert laws.provides_payment_services({"entity_type": "uk_payment_firm"})
    assert not laws.provides_payment_services({"entity_type": "uk_bank"})
    assert laws.provides_payment_services({"entity_type": "uk_bank", "uk_payment_services": True})


def test_the_uk_day_is_londons_and_has_no_weekend_rule():
    # 23:30 UTC in June is half past midnight in London, where summer time runs.
    assert legal_day(datetime(2027, 6, 1, 23, 30, tzinfo=UTC), "GB").isoformat() == "2027-06-02"
    assert legal_day(datetime(2027, 1, 1, 23, 30, tzinfo=UTC), "GB").isoformat() == "2027-01-01"
    assert "GB" in (weekend_rule("GB", "credit_institution", False).unavailable_reason or "")


# --- settings --------------------------------------------------------------------


def test_the_uk_choice_is_not_offered_before_it_is_finished(app_client):
    assert laws.UK_OPEN is False
    resp = _put(app_client, **UK_BANK)
    assert resp.status_code == 422 and "uk_" not in resp.text.replace("'uk_bank'", "")
    _sign_in(app_client)
    page = app_client.get("/settings").text
    assert "uk_" not in page and "FCA" not in page and "United Kingdom" not in page


def test_choosing_a_uk_firm_type_brings_its_laws(app_client, uk_open):
    resp = _put(app_client, **UK_BANK)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["regimes"] == ["uk_incident", "gdpr"]
    assert body["uk_payment_services"] is False and body["uk_financial_stability"] is False
    assert list(body["applicability"]["frameworks"]) == ["uk_incident", "gdpr"]


def test_the_country_is_filled_in_when_it_is_empty(app_client, uk_open):
    assert _put(app_client, entity_type="uk_fca_firm").json()["member_state"] == "GB"


@pytest.mark.parametrize(
    "values, words",
    [
        ({"entity_type": "uk_bank", "member_state": "FI"}, "GB"),
        ({"entity_type": "credit_institution", "member_state": "GB"}, "UK firm type"),
        ({"member_state": "GB"}, "UK firm type"),
        ({**UK_BANK, "regimes": ["dora", "gdpr"]}, "follow from the firm type"),
        ({"entity_type": "other", "regimes": ["uk_incident"]}, "only to UK firms"),
    ],
)
def test_country_type_and_laws_have_to_agree(app_client, uk_open, values, words):
    resp = _put(app_client, **values)
    assert resp.status_code == 422 and words in resp.text, resp.text


def test_an_entity_in_gb_with_an_eu_type_keeps_what_it_has(app_client, uk_open):
    from app.database import get_session_factory

    with get_session_factory()() as db:
        config = db.get(CustomerConfig, SINGLETON_ID) or CustomerConfig(id=SINGLETON_ID)
        config.member_state, config.entity_type = "GB", "credit_institution"
        config.regimes = ["dora", "gdpr"]
        db.add(config)
        db.commit()
    resp = _put(app_client, entity_name="Old Settings Ltd")
    assert resp.status_code == 200, resp.text
    assert resp.json()["applicability"]["frameworks"]["dora"]["applies"] is True


def test_moving_to_the_uk_is_held_for_a_second_person(app_client, uk_open):
    assert _put(app_client, **FI_BANK).status_code == 200
    resp = _put(app_client, **UK_BANK)
    assert resp.status_code == 422 and "DORA" in resp.text  # no reason given
    resp = _put(app_client, **UK_BANK, uk_payment_services=True, reason="The bank moved its seat to London")
    assert resp.status_code == 202, resp.text
    body = resp.json()
    # Nothing of it applies before the check, the country included: half of it
    # would leave a Finnish bank under London time.
    assert (body["entity_type"], body["member_state"]) == ("credit_institution", "FI")
    assert body["uk_payment_services"] is False
    [check] = body["held_changes"]
    assert "DORA" in check["summary"] or "DORA" in str(check)


def test_the_move_applies_once_a_second_admin_agrees(app_client, uk_open):
    from app.database import get_session_factory
    from app.models import Role, User

    with get_session_factory()() as db:
        first = db.scalar(select(User).where(User.email == USERS["admin"][0]))
        db.add(
            User(
                email="second@example.com",
                full_name="Sam Second",
                role=Role.ADMIN,
                hashed_password=first.hashed_password,
            )
        )
        db.commit()
    _put(app_client, **FI_BANK)
    [check] = _put(app_client, **UK_BANK, reason="The bank moved its seat to London").json()["held_changes"]
    token = app_client.post("/auth/token", data={"username": "second@example.com", "password": PASSWORD})
    second = {"Authorization": f"Bearer {token.json()['access_token']}"}
    resp = app_client.post(f"/api/approvals/{check['id']}/approve", json={}, headers=second)
    assert resp.status_code == 200, resp.text
    body = app_client.get("/api/config", headers=second).json()
    assert (body["entity_type"], body["member_state"]) == ("uk_bank", "GB")
    assert body["regimes"] == ["uk_incident", "gdpr"]


# --- incidents and their profile ---------------------------------------------------


def test_a_confirmed_incident_keeps_eu_law_when_the_entity_moves(app_client, uk_open):
    _put(app_client, **FI_BANK)
    compliance = bearer(app_client, "compliance")
    confirmed = post_webhook(app_client)["id"]
    classify_and_confirm(app_client, confirmed, compliance)
    from app.database import get_session_factory

    with get_session_factory()() as db:
        config = db.get(CustomerConfig, SINGLETON_ID)
        config.entity_type, config.member_state = "uk_bank", "GB"
        config.regimes = ["uk_incident", "gdpr"]
        db.commit()
    body = app_client.get(f"/api/incidents/{confirmed}", headers=compliance).json()
    assert body["regulatory_profile"]["regimes"] == ["dora", "gdpr"]
    assert "dora" in body["clocks"]["frameworks"]
    _sign_in(app_client, "compliance")
    page = app_client.get(f"/incidents/{confirmed}").text
    assert "Credit institution; FI; DORA, GDPR" in page


def test_an_eu_profile_has_no_uk_fields_and_a_uk_one_does():
    assert not [k for k in profile_service.fields(FI_BANK) if k.startswith("uk_")]
    uk = profile_service.fields({**UK_BANK, "uk_payment_services": True, "regimes": ["dora"]})
    assert uk["uk_payment_services"] is True and uk["uk_financial_stability"] is False
    assert uk["regimes"] == ["uk_incident", "gdpr"]
    described = profile_service.describe(uk)
    assert described.startswith(laws.UK_FIRMS["uk_bank"].label) and "FCA/PRA, GDPR" in described
    assert "provides payment services" in described


def test_law_names():
    assert [laws.law_name(r) for r in ("dora", "nis2", "gdpr", "uk_incident")] == [
        "DORA",
        "NIS2",
        "GDPR",
        "FCA/PRA",
    ]
    assert laws.law_name("toy") == "TOY"  # a rule file someone added


# --- the settings page ---------------------------------------------------------------


def test_the_settings_page_shows_a_uk_firm_its_own_choices(app_client, uk_open):
    _sign_in(app_client)
    page = app_client.get("/settings").text
    for name in ("uk_payment_services", "uk_financial_stability"):
        assert f'name="{name}"' in page
    assert "set the member state below to GB" in page
    form = {
        "entity_type": "uk_bank",
        "member_state": "gb",
        # Left ticked from before the type was changed: not the firm's choice.
        "regimes": ["dora", "nis2", "gdpr"],
        "uk_payment_services": "true",
        "default_timezone": "Europe/London",
    }
    resp = app_client.post("/settings", data=form, follow_redirects=False)
    assert resp.status_code == 303, resp.text
    page = app_client.get("/settings").text
    assert 'id="uk_payment_services" name="uk_payment_services" value="true"' in page
    body = app_client.get("/api/config", headers=bearer(app_client, "admin")).json()
    assert body["regimes"] == ["uk_incident", "gdpr"] and body["uk_payment_services"] is True
    assert "detailed reports to the FCA and the PRA" in page
    assert applicability_service.entity_type_label("uk_bank") in page


# --- what a UK firm's incidents are assessed under -----------------------------------


def test_a_uk_firms_incident_is_not_run_through_eu_law(app_client, uk_open):
    _put(app_client, **UK_BANK)
    compliance = bearer(app_client, "compliance")
    incident_id = post_webhook(app_client)["id"]
    body = classify_and_confirm(app_client, incident_id, compliance)
    run = body["latest_classification"]
    assert not {"dora", "nis2"} & set(run["results"]) and not {"dora", "nis2"} & set(run["ruleset_versions"])
    assert run["results"]["gdpr"]["result"] == "reportable"
    assert not {"dora", "nis2"} & set(body["clocks"]["frameworks"])
    assert body["regulatory_profile"]["regimes"] == ["uk_incident", "gdpr"]
    _sign_in(app_client, "compliance")
    page = app_client.get(f"/incidents/{incident_id}").text
    assert f"{laws.UK_FIRMS['uk_bank'].label}; GB; FCA/PRA, GDPR" in page


def _correct(client, incident_id, **changes):
    return client.post(
        f"/api/incidents/{incident_id}/profile",
        json={"reason": "The incident happened at the London firm", **changes},
        headers=bearer(client, "compliance"),
    )


def test_a_confirmed_profile_can_be_corrected_to_a_uk_firm_by_two_people(app_client, uk_open):
    _put(app_client, **FI_BANK)
    incident_id = post_webhook(app_client)["id"]
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    assert "GB" in _correct(app_client, incident_id, entity_type="uk_bank").text
    resp = _correct(app_client, incident_id, **UK_BANK)
    assert resp.status_code == 202, resp.text
    assert resp.json()["regulatory_profile"]["entity_type"] == "credit_institution"
    body = approve_checks(app_client, incident_id)
    assert body["regulatory_profile"]["entity_type"] == "uk_bank"
    assert body["regulatory_profile"]["regimes"] == ["uk_incident", "gdpr"]


def test_a_profile_cannot_name_uk_law_before_it_is_finished(app_client):
    _put(app_client, **FI_BANK)
    incident_id = post_webhook(app_client)["id"]
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    resp = _correct(app_client, incident_id, **UK_BANK)
    assert resp.status_code == 422 and "Unknown entity type" in resp.text
    resp = _correct(app_client, incident_id, regimes=["dora", "uk_incident"])
    assert resp.status_code == 422 and "Unknown regime" in resp.text


# --- doing less takes a second person --------------------------------------------------


@pytest.mark.parametrize(
    "before, after, words",
    [
        ({"entity_type": "uk_payment_firm"}, {"entity_type": "uk_fca_firm"}, "final reports would stop"),
        ({"entity_type": "uk_bank"}, {"entity_type": "uk_enhanced_firm"}, "PRA would no longer be told"),
        (
            {"entity_type": "uk_bank", "uk_payment_services": True},
            {"entity_type": "uk_bank", "uk_payment_services": False},
            "4-hour limit",
        ),
        (
            {"entity_type": "uk_bank", "uk_financial_stability": True},
            {"entity_type": "uk_bank", "uk_financial_stability": False},
            "financial system would stop",
        ),
    ],
)
def test_what_a_change_would_ease(before, after, words):
    assert any(words in effect for effect in laws.eased(before, after))
    assert laws.eased(after, before) == []


def test_unticking_payment_services_is_held(app_client, uk_open):
    _put(app_client, **UK_BANK, uk_payment_services=True)
    assert _put(app_client, uk_payment_services=False).status_code == 422
    resp = _put(app_client, uk_payment_services=False, reason="The payments business was sold")
    assert resp.status_code == 202 and resp.json()["uk_payment_services"] is True
