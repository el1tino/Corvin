"""What the countries outside EU law have in common (app/laws.py).

Each has firm types of its own. Choosing one puts the entity under that
country's laws, and the services ask for its country instead of naming one.
What a single country's laws say is tested with that country.
"""

from pathlib import Path

import pytest

from app import laws
from app.schemas.config import ENTITY_TYPES, REGIMES
from app.services import applicability_service, profile_service

STYLES = (Path(__file__).parent.parent / "app/static/style.css").read_text()
FIRMS = [(country, name) for country in laws.ALL_COUNTRIES for name in country.firms]
pytestmark = pytest.mark.usefixtures("singapore")


def test_the_firm_type_says_which_country_it_is():
    assert laws.country_of("uk_bank") is laws.UNITED_KINGDOM
    for other in [*ENTITY_TYPES, "", None, "toy"]:
        assert laws.country_of(other) is None and laws.firm(other) is None


@pytest.mark.parametrize("country, name", FIRMS)
def test_a_firm_type_is_one_countrys_and_says_so_in_its_name(country, name):
    assert laws.country_of(name) is country and name not in ENTITY_TYPES
    assert name.startswith(f"{country.key}_")  # what the pages go by
    assert applicability_service.entity_type_label(name) == laws.firm(name).label
    assert set(laws.laws_of(name)) <= set(REGIMES)


def test_the_laws_follow_from_the_firm_type():
    assert laws.laws_of("uk_bank") == ["uk_incident", "gdpr"]
    assert laws.laws_of("uk_other") == ["gdpr"]


@pytest.mark.parametrize("country", laws.ALL_COUNTRIES)
def test_the_pages_know_how_to_hide_what_is_about_another_country(country):
    chosen = f'option[value^="{country.key}_"]:checked'
    assert STYLES.count(chosen) == 2, "one rule hides the EU's questions, one this country's"
    assert f".{country.key}-only" in STYLES


@pytest.mark.parametrize("country, name", FIRMS)
def test_the_country_and_the_firm_type_go_together(country, name):
    assert laws.mismatch(name, country.code) is None
    assert country.code in laws.mismatch(name, "FI")
    assert country.in_words in laws.mismatch("credit_institution", country.code)
    assert country.in_words in laws.mismatch("", country.code)
    assert laws.mismatch("credit_institution", "FI") is None


@pytest.mark.parametrize("country, name", FIRMS)
def test_a_profile_has_the_questions_of_its_own_country_only(country, name):
    asked = {field for other in laws.ALL_COUNTRIES for field in other.profile_fields}
    profile = profile_service.fields({"entity_type": name, "regimes": ["dora"], **dict.fromkeys(asked, 1)})
    assert profile["regimes"] == laws.laws_of(name) and profile["member_state"] == country.code
    assert {field for field in asked if field in profile} == set(country.profile_fields)
    assert not asked & set(profile_service.fields({"entity_type": "credit_institution"}))
