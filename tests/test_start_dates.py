"""Every rule version and every time limit has a start date.

A law change can then be installed before it applies and switches itself on,
and an incident keeps the rules that were in force when it began for the
organisation: when it became aware or, where the country's NIS2 law counts
from detection (Finland), when the incident was detected.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, date, datetime, timedelta

import deadlines_on_record
import pytest
from conftest import DEMO_WEBHOOK_PAYLOAD, USERS
from sqlalchemy import select

from app.clocks import compute_dora_clock, compute_gdpr_clock, compute_nis2_clock, dora, gdpr, nis2, uk
from app.clocks.start_dates import in_force, legal_day
from app.models import AuditEvent, CustomerConfig, IncidentSource, User
from app.models.customer_config import SINGLETON_ID
from app.rules_engine.loader import load_all_rulesets, load_ruleset_versions
from app.services import clock_service, incident_service, repeat_service, rules_service

# New Year's Eve and New Year's Day in Helsinki, two hours apart.
OLD_YEAR = datetime(2026, 12, 31, 21, 0, tzinfo=UTC)
NEW_YEAR = datetime(2026, 12, 31, 23, 0, tzinfo=UTC)
START = date(2027, 1, 1)


# --- choosing a version ---------------------------------------------------------


def test_nothing_about_older_incidents_changes():
    assert deadlines_on_record.current() == deadlines_on_record.on_record()


def test_the_newest_version_that_has_started_is_used():
    old, new = _toy(1, date(2025, 1, 17)), _toy(2, START)
    assert in_force([old, new], date(2026, 12, 31)) is old
    assert in_force([old, new], START) is new


def test_a_correction_starts_with_the_version_it_corrects():
    """Version 3 repairs version 1. It must not displace the later law."""
    old, new, repaired = _toy(1, date(2025, 1, 17)), _toy(2, START), _toy(3, date(2025, 1, 17))
    assert in_force([old, new, repaired], date(2026, 12, 31)) is repaired
    assert in_force([old, new, repaired], date(2027, 6, 1)) is new


def test_an_incident_from_before_the_first_version_uses_the_first():
    old, new = _toy(1, date(2025, 1, 17)), _toy(2, START)
    assert in_force([new, old], date(2024, 5, 1)) is old


def test_a_law_starts_at_midnight_in_the_entitys_country():
    assert legal_day(NEW_YEAR, "FI") == START and legal_day(OLD_YEAR, "FI") == date(2026, 12, 31)
    assert legal_day(datetime(2026, 12, 31, 23, 30, tzinfo=UTC), "IE") == date(2026, 12, 31)
    # No country set: Brussels time.
    assert legal_day(datetime(2026, 12, 31, 22, 59, tzinfo=UTC), "") == date(2026, 12, 31)
    assert legal_day(NEW_YEAR, None) == START


def _toy(version: int, applies_from: date) -> gdpr.GdprLimits:
    return replace(gdpr.LIMITS[0], version=version, applies_from=applies_from)


# --- rule files -----------------------------------------------------------------


def _rule_file(folder, version: int, applies_from: str = "") -> None:
    start = f"applies_from: {applies_from}\n" if applies_from else ""
    (folder / f"toy_v{version}.yaml").write_text(
        f"version: {version}\nframework: toy\n{start}rules:\n"
        f"  - id: toy.r\n    description: v{version}\n    logic: {{field: x, op: is_true}}\n"
    )


def test_every_version_is_loaded_and_the_day_decides(tmp_path):
    _rule_file(tmp_path, 1, "2025-01-17")
    _rule_file(tmp_path, 2, "2027-01-01")
    assert [r.version for r in load_ruleset_versions(tmp_path)["toy"]] == [1, 2]
    assert load_all_rulesets(tmp_path, on=date(2026, 12, 31))["toy"].version == 1
    assert load_all_rulesets(tmp_path, on=START)["toy"].version == 2


@pytest.mark.parametrize("applies_from", ["", "soon", "2027"])
def test_a_rule_file_without_a_start_date_is_refused(tmp_path, applies_from):
    _rule_file(tmp_path, 1, applies_from)
    with pytest.raises(ValueError, match="toy version 1 .*applies_from"):
        load_ruleset_versions(tmp_path)


def test_two_files_with_one_version_number_are_refused(tmp_path):
    _rule_file(tmp_path, 1, "2025-01-17")
    (tmp_path / "toy_copy.yaml").write_text((tmp_path / "toy_v1.yaml").read_text())
    with pytest.raises(ValueError, match="toy version 1 .*twice"):
        load_ruleset_versions(tmp_path)


# --- time limits ----------------------------------------------------------------


@pytest.fixture()
def shorter_limits(monkeypatch):
    """Made-up amendments, installed before they apply on 1 January 2027."""
    monkeypatch.setattr(
        dora,
        "LIMITS",
        (
            *dora.LIMITS,
            replace(
                dora.LIMITS[-1],
                version=2,
                applies_from=START,
                law="Delegated Regulation 2026/999",
                after_classification_hours=2,
                after_awareness_hours=12,
                intermediate_hours=48,
                final_months=2,
            ),
        ),
    )
    monkeypatch.setattr(
        gdpr, "LIMITS", (*gdpr.LIMITS, replace(gdpr.LIMITS[-1], version=2, applies_from=START, hours=96))
    )
    amended = replace(
        nis2.FINLAND, version=2, applies_from=START, early_warning_hours=12, notification_hours=48
    )
    monkeypatch.setitem(nis2.JURISDICTIONS, "FI", (nis2.FINLAND, amended))
    monkeypatch.setattr(
        nis2,
        "DIRECTIVE_VERSIONS",
        (nis2.DIRECTIVE, replace(nis2.DIRECTIVE, version=2, applies_from=START, early_warning_hours=6)),
    )


def _hours(clock, start: datetime) -> list[float]:
    return [(d.due_at - start) / timedelta(hours=1) for d in clock.deadlines]


def test_installing_new_limits_changes_no_older_deadline(shorter_limits):
    assert deadlines_on_record.current() == deadlines_on_record.on_record()


def test_new_limits_switch_themselves_on(shorter_limits):
    before = compute_dora_clock(OLD_YEAR, OLD_YEAR, member_state="FI")
    assert _hours(before, OLD_YEAR)[:2] == [4, 76]
    after = compute_dora_clock(NEW_YEAR, NEW_YEAR, member_state="FI")
    assert _hours(after, NEW_YEAR)[:2] == [2, 50]
    first, second, final = after.deadlines
    assert final.due_at == datetime(2027, 3, 3, 1, 0, tzinfo=UTC)
    assert "2 hours from classification" in first.basis and "2026/999" in first.basis
    assert "48 hours" in second.basis and "2 months" in final.basis
    assert after.method == "Delegated Regulation 2026/999 Article 5" != before.method
    capped = compute_dora_clock(NEW_YEAR, NEW_YEAR + timedelta(hours=11), member_state="FI").deadlines[0]
    assert capped.due_at == NEW_YEAR + timedelta(hours=12) and "12 hours from awareness" in capped.basis

    assert _hours(compute_gdpr_clock(OLD_YEAR, member_state="FI"), OLD_YEAR) == [72]
    assert _hours(compute_gdpr_clock(NEW_YEAR, member_state="FI"), NEW_YEAR) == [96]


def test_finlands_nis2_rules_follow_the_detection_time(shorter_limits):
    """Aware in the new year of something detected in the old one."""
    clock = compute_nis2_clock(NEW_YEAR, detected_at=OLD_YEAR, member_state="FI")
    assert _hours(clock, OLD_YEAR)[:2] == [24, 72]
    clock = compute_nis2_clock(NEW_YEAR, detected_at=NEW_YEAR, member_state="FI")
    assert _hours(clock, NEW_YEAR)[:2] == [12, 48]
    # Elsewhere the Directive's awareness decides.
    clock = compute_nis2_clock(NEW_YEAR, detected_at=OLD_YEAR, member_state="DE")
    assert _hours(clock, NEW_YEAR)[:2] == [6, 72]


def test_every_limit_says_when_it_starts_and_which_law_sets_it():
    versions = [*dora.LIMITS, *gdpr.LIMITS, *nis2.DIRECTIVE_VERSIONS, *uk.LIMITS]
    versions += [rule for rules in nis2.JURISDICTIONS.values() for rule in rules]
    for version in versions:
        assert isinstance(version.applies_from, date) and version.version >= 1
    assert dora.LIMITS[0].applies_from == date(2025, 3, 12)  # 2025/301, the twentieth day after publication
    assert gdpr.LIMITS[0].applies_from == date(2018, 5, 25)  # GDPR Article 99(2)
    assert nis2.DIRECTIVE.applies_from == date(2024, 10, 18)  # NIS2 Article 41(1)
    assert nis2.FINLAND.applies_from == date(2025, 4, 8)  # Act 124/2025 section 47
    assert uk.LIMITS[0].applies_from == date(2027, 3, 18)  # FCA 2026/6, PRA 2026 rules


# --- incidents ------------------------------------------------------------------


@pytest.fixture()
def db(app_client):
    from app.database import get_session_factory

    with get_session_factory()() as session:
        config = session.get(CustomerConfig, SINGLETON_ID) or CustomerConfig(id=SINGLETON_ID)
        config.entity_type, config.member_state = "credit_institution", "FI"
        config.regimes = ["dora", "gdpr"]
        session.add(config)
        session.commit()
        yield session


@pytest.fixture()
def stricter_dora(monkeypatch):
    """A made-up version 3 from 1 January 2027: an incident is only major
    above 50% of clients, whatever else it met."""
    current = rules_service.RULESETS["dora"][-1]
    data = {
        "version": 3,
        "framework": "dora",
        "applies_from": START,
        "rules": [
            {
                "id": "dora.half_the_clients",
                "description": "More than half of the clients",
                "logic": {"field": "affected_clients_pct", "op": "gt", "value": 50},
            }
        ],
    }
    from app.rules_engine.loader import parse_ruleset

    monkeypatch.setitem(rules_service.RULESETS, "dora", (current, parse_ruleset(data)))


def _user(db, role: str = "compliance") -> User:
    return db.scalars(select(User).where(User.email == USERS[role][0])).one()


def _incident(db, aware: datetime | None, detected: datetime | None = None, **facts):
    return incident_service.create_incident(
        db,
        title="Customer records taken",
        source=IncidentSource.MANUAL,
        facts={**DEMO_WEBHOOK_PAYLOAD["facts"], **facts},
        detected_at=detected,
        awareness_at=aware,
        created_by=_user(db),
    )


@pytest.fixture()
def in_2027(monkeypatch):
    """Corvin refuses times in the future, so the tests run as if in 2027."""
    monkeypatch.setattr(incident_service, "_refuse_future", lambda **times: None)


def test_new_rules_apply_to_new_incidents_only(db, stricter_dora, in_2027):
    for aware, version, result in [(OLD_YEAR, 2, "reportable"), (NEW_YEAR, 3, "not_reportable")]:
        run = incident_service.run_classification(db, _incident(db, aware), _user(db))
        assert run.ruleset_versions["dora"] == version
        assert run.results["dora"]["result"] == result


def test_without_an_awareness_time_detection_decides(db, stricter_dora, in_2027):
    for detected, version in [(OLD_YEAR, 2), (NEW_YEAR, 3)]:
        run = incident_service.run_classification(db, _incident(db, None, detected), _user(db))
        assert run.ruleset_versions["dora"] == version


def test_finlands_nis2_criteria_follow_the_detection_time(db, monkeypatch, in_2027):
    config = db.get(CustomerConfig, SINGLETON_ID)
    config.entity_type, config.regimes = "not_financial", ["nis2"]
    db.commit()
    (current,) = rules_service.RULESETS["nis2"]
    monkeypatch.setitem(
        rules_service.RULESETS, "nis2", (current, replace(current, version=2, applies_from=START))
    )
    run = incident_service.run_classification(db, _incident(db, NEW_YEAR, OLD_YEAR), _user(db))
    assert run.ruleset_versions == {"nis2": 1}
    config.member_state = "DE"
    db.commit()
    run = incident_service.run_classification(db, _incident(db, NEW_YEAR, OLD_YEAR), _user(db))
    assert run.ruleset_versions == {"nis2": 2}


def test_moving_the_awareness_time_past_a_start_date_reopens_the_decision(db, stricter_dora, in_2027):
    """The other rules would decide differently, so a person looks again."""
    incident = _incident(db, OLD_YEAR, OLD_YEAR)
    run = incident_service.run_classification(db, incident, _user(db))
    incident_service.confirm_classification(db, incident, run.id, _user(db))
    assert incident.review_opened_at is None

    earlier = OLD_YEAR - timedelta(hours=1)
    incident_service.update_facts(
        db, incident, facts=incident.facts, awareness_at=earlier, actor=_user(db), reason="A log shows it."
    )
    assert incident.review_opened_at is None  # still the same rules

    incident_service._set_values(db, incident, {"awareness_at": NEW_YEAR}, actor=_user(db))
    db.commit()
    assert incident.review_opened_at is not None
    latest = incident_service.latest_classification_run(incident)
    assert latest.ruleset_versions["dora"] == 3 and not latest.is_confirmed
    (opened,) = db.scalars(
        select(AuditEvent).where(
            AuditEvent.incident_id == incident.id, AuditEvent.event_type == "review.opened"
        )
    )
    assert "different rules" in opened.summary
    # The confirmed decision governs until then (brief item C3).
    assert "dora" in clock_service.compute_incident_clocks(incident, run)


def test_an_unconfirmed_classification_is_run_again_under_the_right_rules(db, stricter_dora, in_2027):
    incident = _incident(db, OLD_YEAR, OLD_YEAR)
    old = incident_service.run_classification(db, incident, _user(db))
    incident_service.confirm_awareness(db, incident, awareness_at=NEW_YEAR, actor=_user(db))
    latest = incident_service.latest_classification_run(incident)
    assert (old.ruleset_versions["dora"], latest.ruleset_versions["dora"]) == (2, 3)
    # A page opened before the change still offers the old run.
    with pytest.raises(incident_service.StaleClassificationError, match="other rules"):
        incident_service.confirm_classification(db, incident, old.id, _user(db))
    reason = "Below half of the clients."
    incident_service.confirm_classification(db, incident, latest.id, _user(db), reason=reason)
    assert incident_service.latest_confirmed_run(incident).id == latest.id


def test_a_run_under_a_corrected_version_can_still_be_confirmed(db, monkeypatch):
    """Version 1 of the DORA rules started with version 2, so incidents
    classified under it before are not stopped."""
    first, second = rules_service.RULESETS["dora"]
    assert first.applies_from == second.applies_from == date(2025, 1, 17)  # DORA Article 64
    monkeypatch.setitem(rules_service.RULESETS, "dora", (first,))
    incident = _incident(db, datetime(2026, 3, 10, 9, tzinfo=UTC))
    run = incident_service.run_classification(db, incident, _user(db))
    monkeypatch.setitem(rules_service.RULESETS, "dora", (first, second))
    assert run.ruleset_versions["dora"] == 1
    assert incident_service.confirm_classification(db, incident, run.id, _user(db)).is_confirmed


def test_repeats_are_judged_by_the_rules_of_the_last_one(db, stricter_dora, in_2027):
    from test_repeats import MINOR
    from test_repeats import _incident as repeat

    december, january = OLD_YEAR - timedelta(days=30), NEW_YEAR + timedelta(days=5)
    repeat(db, december - timedelta(days=30), economic_impact_amount_eur=MINOR["economic_impact_amount_eur"])
    repeat(db, december)
    assert len(repeat_service.check(db, now=january).proposed) == 1

    repeat(db, december, "human_error")
    repeat(db, january, "human_error")
    assert repeat_service.check(db, now=january).proposed == []  # 12% of clients, not over half


def test_provisional_deadlines_follow_the_new_limits(db, shorter_limits, in_2027):
    settings = {"member_state": "FI", "entity_type": "credit_institution", "regimes": ["dora", "gdpr"]}
    for aware, hours in [(OLD_YEAR, [24, 72]), (NEW_YEAR, [12, 96])]:
        found = clock_service.provisional_deadlines(_incident(db, aware), settings)
        assert [(p.deadline.due_at - aware) / timedelta(hours=1) for p in found] == hours
        assert f"{hours[0]} hours from awareness" in found[0].deadline.basis
