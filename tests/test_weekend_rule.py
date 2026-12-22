"""Delegated Regulation 2025/301 Article 5(4) and (5).

(4) A DORA deadline that falls on a weekend day or a bank holiday in the
    entity's member state may be met by noon of the next working day.
(5) Not for the initial notification or intermediate report of credit
    institutions, central counterparties, operators of trading venues and
    other financial entities identified as essential or important entities
    under NIS2 Article 3. Their final report still moves.

Every move, and every refusal to move, is explained next to the deadline.
"""

import re
from datetime import UTC, date, datetime, timedelta

from conftest import DEMO_WEBHOOK_PAYLOAD, PASSWORD, USERS, bearer, classify_and_confirm, post_webhook
from test_services_db import _setup

from app.clocks import compute_dora_clock
from app.clocks.start_dates import MEMBER_STATE_TIMEZONES
from app.clocks.working_days import WeekendRule, apply_weekend_rule
from app.models import CustomerConfig
from app.models.customer_config import SINGLETON_ID
from app.services import clock_service
from app.services.working_day_service import holiday_name, weekend_rule_for

AMS = "Europe/Amsterdam"
KINGS_DAY = date(2026, 4, 27)  # a Monday


def _rule(excluded_because=None, holidays=None, unavailable=None):
    holidays = holidays or {}
    return WeekendRule(
        member_state="NL",
        timezone=AMS,
        holiday_name=holidays.get,
        excluded_because=excluded_because,
        unavailable_reason=unavailable,
    )


def test_saturday_deadline_moves_to_noon_on_monday():
    sat = datetime(2026, 3, 14, 9, 0, tzinfo=UTC)  # 10:00 in Amsterdam
    moved = apply_weekend_rule(sat, "initial", _rule())
    assert moved.due_at == datetime(2026, 3, 16, 11, 0, tzinfo=UTC)  # Monday 12:00 CET
    assert moved.original_due_at == sat
    assert "Article 5(4)" in moved.note and "Saturday" in moved.note and "12:00" in moved.note


def test_weekday_deadline_is_left_alone_without_a_note():
    wed = datetime(2026, 3, 11, 9, 0, tzinfo=UTC)
    same = apply_weekend_rule(wed, "initial", _rule())
    assert same.due_at == wed and same.original_due_at is None and same.note is None


def test_local_time_decides_the_day_not_utc():
    # Friday 23:30 UTC is already Saturday 00:30 in Amsterdam.
    late_friday = datetime(2026, 3, 13, 23, 30, tzinfo=UTC)
    assert apply_weekend_rule(late_friday, "initial", _rule()).due_at == datetime(
        2026, 3, 16, 11, 0, tzinfo=UTC
    )


def test_bank_holiday_is_skipped_as_well():
    sunday = datetime(2026, 4, 26, 15, 0, tzinfo=UTC)
    moved = apply_weekend_rule(sunday, "final", _rule(holidays={KINGS_DAY: "Koningsdag"}))
    assert moved.due_at == datetime(2026, 4, 28, 10, 0, tzinfo=UTC)  # Tuesday 12:00 CEST
    on_holiday = apply_weekend_rule(
        datetime(2026, 4, 27, 8, 0, tzinfo=UTC), "intermediate", _rule(holidays={KINGS_DAY: "Koningsdag"})
    )
    assert on_holiday.due_at == datetime(2026, 4, 28, 10, 0, tzinfo=UTC)
    assert "Koningsdag" in on_holiday.note


def test_excluded_entities_keep_weekend_deadlines_for_initial_and_intermediate_only():
    sat = datetime(2026, 3, 14, 9, 0, tzinfo=UTC)
    rule = _rule(excluded_because="a credit institution")
    for stage in ("initial", "intermediate"):
        kept = apply_weekend_rule(sat, stage, rule)
        assert kept.due_at == sat and kept.original_due_at is None
        assert "Article 5(5)" in kept.note and "credit institution" in kept.note
    assert apply_weekend_rule(sat, "final", rule).due_at == datetime(2026, 3, 16, 11, 0, tzinfo=UTC)


def test_rule_not_applied_when_member_state_unknown_says_so():
    sat = datetime(2026, 3, 14, 9, 0, tzinfo=UTC)
    kept = apply_weekend_rule(sat, "final", _rule(unavailable="no member state is set in Settings"))
    assert kept.due_at == sat and "no member state" in kept.note


def test_dora_clock_applies_the_rule_and_projects_from_the_moved_deadline():
    clock = compute_dora_clock(
        awareness_at=datetime(2026, 3, 13, 10, 0, tzinfo=UTC),
        classification_at=datetime(2026, 3, 13, 22, 0, tzinfo=UTC),  # +4h = Sat 03:00 local
        weekend_rule=_rule(),
    )
    initial, intermediate, _final = clock.deadlines
    assert initial.due_at == datetime(2026, 3, 16, 11, 0, tzinfo=UTC)
    assert initial.original_due_at == datetime(2026, 3, 14, 2, 0, tzinfo=UTC)
    assert "Article 5(4)" in initial.adjustment
    assert intermediate.due_at == datetime(2026, 3, 19, 11, 0, tzinfo=UTC)  # 72h after Monday noon
    assert intermediate.adjustment is None


def test_without_a_rule_the_clock_is_unchanged():
    clock = compute_dora_clock(
        awareness_at=datetime(2026, 3, 13, 10, 0, tzinfo=UTC),
        classification_at=datetime(2026, 3, 13, 22, 0, tzinfo=UTC),
    )
    assert clock.deadlines[0].due_at == datetime(2026, 3, 14, 2, 0, tzinfo=UTC)
    assert all(d.adjustment is None for d in clock.deadlines)


# --- from the settings ---------------------------------------------------------------


def _config(**values):
    return CustomerConfig(id=SINGLETON_ID, **values)


def test_rule_from_settings_uses_the_member_state_calendar():
    rule = weekend_rule_for(_config(member_state="NL", entity_type="investment_firm", regimes=["dora"]))
    assert rule.timezone == AMS and rule.excluded_because is None
    assert rule.holiday_name(KINGS_DAY)  # national holidays come from the member state
    assert rule.holiday_name(date(2026, 4, 28)) is None


def test_who_is_excluded_under_article_5_5():
    for entity_type, words in [
        ("credit_institution", "credit institution"),
        ("central_counterparty", "central counterparty"),
        ("trading_venue", "trading venue"),
    ]:
        rule = weekend_rule_for(_config(member_state="NL", entity_type=entity_type, regimes=["dora"]))
        assert words in rule.excluded_because.lower()
    identified = weekend_rule_for(
        _config(
            member_state="NL", entity_type="investment_firm", regimes=["dora"], nis2_identified_entity=True
        )
    )
    assert "NIS2 Article 3" in identified.excluded_because
    unset = weekend_rule_for(_config(member_state="NL"))
    assert "entity type" in unset.excluded_because  # unknown: the safe, earlier deadline
    assert "member state" in weekend_rule_for(_config(member_state="")).unavailable_reason
    assert "member state" in weekend_rule_for(None).unavailable_reason


def test_incident_clocks_use_the_settings_in_force_at_confirmation(db_session):
    db_session.add(
        CustomerConfig(
            id=SINGLETON_ID,
            entity_name="Acme",
            member_state="NL",
            entity_type="investment_firm",
            regimes=["dora", "gdpr"],
        )
    )
    db_session.commit()
    user, _, incident, run = _setup(db_session)  # aware Sun 2026-02-01 08:00 UTC
    assert incident.regulatory_profile["member_state"] == "NL"  # frozen at confirmation (C2)
    run.confirmed_at = datetime(2026, 2, 1, 9, 0, tzinfo=UTC)  # found major Sunday 09:00: due 13:00 UTC
    db_session.commit()
    initial = clock_service.compute_incident_clocks(incident, run)["dora"].deadlines[0]
    assert initial.original_due_at == datetime(2026, 2, 1, 13, 0, tzinfo=UTC)
    assert initial.due_at == datetime(2026, 2, 2, 11, 0, tzinfo=UTC)  # Monday 12:00 CET


def test_incident_page_and_api_show_why_a_deadline_moved(app_client):
    from app.database import get_session_factory
    from app.models import Incident

    admin = bearer(app_client, "admin")
    resp = app_client.patch(
        "/api/config",
        json={
            "member_state": "NL",
            "entity_type": "payment_or_e_money_institution",
            "regimes": ["dora", "gdpr"],
        },
        headers=admin,
    )
    assert resp.status_code == 200, resp.text
    compliance = bearer(app_client, "compliance")
    incident_id = post_webhook(
        app_client,
        {
            **DEMO_WEBHOOK_PAYLOAD,
            "detected_at": "2026-03-14T08:00:00Z",
            "awareness_at": "2026-03-14T08:15:00Z",
        },
    )["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    with get_session_factory()() as session:  # found major on Saturday morning, not today
        (run,) = [r for r in session.get(Incident, incident_id).classification_runs if r.is_confirmed]
        run.confirmed_at = datetime(2026, 3, 14, 9, 0, tzinfo=UTC)
        session.commit()

    clocks = app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()["clocks"]
    initial = clocks["frameworks"]["dora"]["deadlines"][0]
    assert initial["due_at"] == "2026-03-16T11:00:00+00:00"
    assert initial["original_due_at"] == "2026-03-14T13:00:00+00:00"
    assert "2025/301 Article 5(4)" in initial["adjustment"]
    gdpr = clocks["frameworks"]["gdpr"]["deadlines"][0]
    assert gdpr["adjustment"] is None  # the rule is DORA's alone

    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "Article 5(4)" in page and "Moved from" in page


def test_settings_page_saves_the_nis2_identification(app_client):
    app_client.post("/login", data={"username": USERS["admin"][0], "password": PASSWORD})
    assert 'name="nis2_identified_entity"' in app_client.get("/settings").text
    form = {
        "entity_type": "investment_firm",
        "regimes": ["dora"],
        "nis2_identified_entity": "true",
        "member_state": "NL",
        "default_timezone": "Europe/Brussels",
    }
    assert app_client.post("/settings", data=form, follow_redirects=False).status_code == 303
    admin = bearer(app_client, "admin")
    assert app_client.get("/api/config", headers=admin).json()["nis2_identified_entity"] is True


def test_a_half_day_is_a_working_day():
    """Swedish banks close at two on Maundy Thursday. A deadline that morning
    stays: Article 5(4) moves one that falls on a bank holiday."""
    assert holiday_name("SE", date(2026, 4, 2)) is None  # Maundy Thursday (from 2pm)
    assert holiday_name("SE", date(2026, 4, 3)) == "Good Friday"
    assert holiday_name("LU", date(2026, 12, 24)) is None  # Christmas Eve (afternoon)
    assert holiday_name("LU", date(2026, 12, 25)) == "Christmas Day"


def test_every_remark_in_a_holidays_name_is_known():
    """A new version of the `holidays` package can word a half day in a new
    way. Then this fails, instead of deadlines moving a day later."""
    known = re.compile(
        r"\(observed\)|\(substituted from [\d/]+\)|\(Three Kings' Day and Orthodox Christmas\)"
    )
    for country in MEMBER_STATE_TIMEZONES:
        for year in range(2025, 2036):
            for day in range(366):
                name = holiday_name(country, date(year, 1, 1) + timedelta(days=day)) or ""
                assert "(" not in known.sub("", name), (country, year, name)
