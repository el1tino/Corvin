"""DORA repeat incidents (Delegated Regulation 2024/1772 Article 8(2)).

Incidents that are not major on their own count as one major incident when
at least two of them happened within six months, share an apparent root
cause and together meet the criteria. Corvin looks every month and proposes
the combined incident; a person confirms it like any other.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from urllib.parse import unquote

import pytest
from conftest import PASSWORD, USERS, bearer
from sqlalchemy import select
from test_held_changes import _second_admin

from app.audit.service import verify_full_trail
from app.clocks.utils import ensure_utc
from app.models import (
    Approval,
    AuditEvent,
    CustomerConfig,
    Incident,
    IncidentSource,
    IncidentStatus,
    User,
)
from app.models.customer_config import SINGLETON_ID
from app.rules_engine.loader import load_all_rulesets
from app.services import clock_service, incident_service, lease_service, profile_service, repeat_service

NOW = datetime(2026, 9, 15, 9, 0, tzinfo=UTC)
# One alone meets no threshold of Article 9. Two together pass 10% of
# clients and EUR 100,000, with critical services affected.
MINOR = {
    "critical_services_affected": True,
    "malicious_unauthorised_access": False,
    "affected_clients_pct": 6,
    "affected_clients_count": 900,
    "affected_financial_counterparts_pct": 0,
    "affected_transactions_count_pct": 1,
    "affected_transactions_value_pct": 1,
    "relevant_clients_or_counterparts_affected": False,
    "reputational_impact": False,
    "incident_duration_hours": 5,
    "downtime_minutes": 50,
    "downtime_affects_critical_functions": True,
    "member_states_affected_count": 1,
    "data_loss_confidentiality": False,
    "data_loss_integrity": False,
    "data_loss_availability": False,
    "data_loss_authenticity": False,
    "data_loss_adverse_impact": False,
    "economic_impact_amount_eur": 60000,
    "personal_data_involved": True,
}


@pytest.fixture
def db(app_client):
    from app.database import get_session_factory

    with get_session_factory()() as session:
        _bank(session)
        yield session


def _bank(db, **values) -> CustomerConfig:
    config = db.get(CustomerConfig, SINGLETON_ID) or CustomerConfig(id=SINGLETON_ID)
    defaults = {"entity_type": "credit_institution", "regimes": ["dora", "gdpr"], "member_state": "FI"}
    for field, value in {**defaults, **values}.items():
        setattr(config, field, value)
    db.add(config)
    db.commit()
    return config


def _user(db, role="compliance") -> User:
    return db.scalars(select(User).where(User.email == USERS[role][0])).one()


def _incident(db, at: datetime, cause: str | None = "failed_change", *, confirmed=True, **facts) -> Incident:
    """An incident of `at`, classified and closed with that root cause."""
    incident = incident_service.create_incident(
        db,
        title=f"Outage of {at:%d %B}",
        source=IncidentSource.MANUAL,
        facts={**MINOR, **facts},
        detected_at=at,
        awareness_at=at,
        created_by=_user(db),
    )
    run = incident_service.run_classification(db, incident, _user(db))
    if confirmed:
        run.is_confirmed = True
        run.confirmed_at, run.confirmed_by_id = at, _user(db).id
        incident.classification_confirmed_at = at
    incident.status = IncidentStatus.CLOSED
    incident.closed_at = at + timedelta(days=1)
    incident.root_cause = cause
    db.commit()
    return incident


def _day(month: int, day: int) -> datetime:
    return datetime(2026, month, day, 12, 0, tzinfo=UTC)


def _checked(db) -> list[AuditEvent]:
    query = select(AuditEvent).where(AuditEvent.event_type == "repeats.checked").order_by(AuditEvent.seq)
    return list(db.scalars(query))


def test_two_minor_incidents_with_one_cause_are_proposed_as_one_major(db):
    first, second = _incident(db, _day(4, 2)), _incident(db, _day(8, 20))
    result = repeat_service.check(db, now=NOW)
    (combined,) = result.proposed

    assert combined.source is IncidentSource.REPEAT_CHECK
    assert combined.combines == [first.id, second.id]
    # Proposed, not decided: a person confirms it.
    assert combined.status is IncidentStatus.PENDING_CONFIRMATION
    assert combined.classification_confirmed_at is None and combined.awareness_confirmed_by_id is None
    run = incident_service.latest_classification_run(combined)
    assert run.results["dora"]["result"] == "reportable"
    # Only DORA counts repeats together; each breach keeps its own GDPR decision.
    assert run.results["gdpr"]["result"] == run.results["nis2"]["result"] == "not_applicable"
    assert "Settings" not in str(run.results["gdpr"])  # GDPR is selected there
    assert "personal_data_involved" not in combined.facts
    # Neither title is copied: erasing one of them later must erase it everywhere.
    assert first.title not in combined.title + combined.description
    assert "2 incidents" in combined.title

    (event,) = _checked(db)
    assert event.payload["compared"] == 2 and event.payload["proposed"] == [combined.id]
    assert verify_full_trail(db).ok


def test_the_deadline_follows_the_last_incident(db):
    """Implementing Regulation 2025/302 Annex II field 2.2: for recurring
    incidents, awareness is when the last one was detected. That is over a
    day ago, so the report is due 4 hours after a person confirms
    (2025/301 Article 5(2))."""
    _incident(db, _day(4, 2))
    last = _incident(db, _day(8, 20))
    last.awareness_at = _day(8, 20) + timedelta(hours=2)
    db.commit()
    (combined,) = repeat_service.check(db, now=NOW).proposed
    assert combined.detected_at == combined.awareness_at == last.detected_at != last.awareness_at
    run = incident_service.latest_classification_run(combined)
    incident_service.confirm_classification(db, combined, run.id, _user(db))
    confirmed = incident_service.latest_confirmed_run(combined)
    clock = clock_service.compute_incident_clocks(combined, confirmed)["dora"]
    assert clock.deadlines[0].due_at == confirmed.confirmed_at + timedelta(hours=4)


def test_before_that_the_page_counts_from_the_check_not_from_weeks_ago(db):
    """Provisional is the earliest the deadline can fall, and these
    incidents only count together since the check found them."""
    _incident(db, _day(4, 2))
    _incident(db, _day(8, 20))
    (combined,) = repeat_service.check(db, now=NOW).proposed
    db.refresh(combined)
    # The dashboard passes today's settings, where GDPR applies too.
    settings = profile_service.from_config(db.get(CustomerConfig, SINGLETON_ID))
    (due,) = clock_service.provisional_deadlines(combined, settings)
    assert due.deadline.due_at == ensure_utc(combined.created_at) + timedelta(hours=4)
    assert due.anchor_event == "repeat_check" and "Article 5(2)" in due.deadline.basis


def test_the_figures_are_added_up_and_yes_wins(db):
    _incident(db, _day(4, 2), reputational_impact=True)
    _incident(db, _day(8, 20), downtime_minutes=80, member_states_affected_count=2)
    (combined,) = repeat_service.check(db, now=NOW).proposed
    assert combined.facts["affected_clients_pct"] == 12
    assert combined.facts["affected_clients_count"] == 1800
    assert combined.facts["economic_impact_amount_eur"] == 120000
    assert combined.facts["incident_duration_hours"] == 10
    assert combined.facts["downtime_minutes"] == 130
    assert combined.facts["reputational_impact"] is True
    assert combined.facts["data_loss_confidentiality"] is False
    # Which countries were hit is not recorded, so these are not added up.
    assert combined.facts["member_states_affected_count"] == 2


def test_downtime_counts_only_where_critical_functions_were_down():
    combined = repeat_service.combine(
        [
            {"downtime_minutes": 90, "downtime_affects_critical_functions": True},
            {"downtime_minutes": 500, "downtime_affects_critical_functions": False},
        ]
    )
    assert combined.at_least["downtime_minutes"] == 90
    assert combined.at_least["downtime_affects_critical_functions"] is True


def test_downtime_nobody_called_critical_is_not_counted_as_known():
    """50 minutes of critical downtime and 90 that may not have been: over
    two hours only if they were, so it is a missing fact."""
    combined = repeat_service.combine(
        [
            {"downtime_minutes": 50, "downtime_affects_critical_functions": True},
            {"downtime_minutes": 90, "downtime_affects_critical_functions": None},
        ]
    )
    assert combined.at_least["downtime_minutes"] == 50
    assert "downtime_minutes" not in combined.certain


def test_shares_never_add_up_to_more_than_everyone():
    combined = repeat_service.combine([{"affected_clients_pct": 70}, {"affected_clients_pct": 60}])
    assert combined.at_least["affected_clients_pct"] == 100


def test_every_fact_the_dora_rules_use_has_a_way_to_combine():
    """A later version of the rules that asks for a new fact fails here
    until someone decides how that fact is combined. The one
    extra decides nothing, but the clients of any of them must be told."""
    ruleset = load_all_rulesets()["dora"]
    used = {field for rule in ruleset.rules for field in rule.missing_fields({})}
    assert used | {"clients_financial_interests_affected"} == set(repeat_service.COMBINED_FACTS)


@pytest.mark.parametrize(
    "first, second, found",
    [
        (_day(3, 10), _day(9, 10), True),  # 184 days, and six calendar months exactly
        (_day(3, 10), _day(9, 11), False),
        # The whole last day belongs to the six months (1182/71 Article 3(2)(c)).
        (datetime(2026, 3, 10, 6, tzinfo=UTC), datetime(2026, 9, 10, 20, tzinfo=UTC), True),
        (_day(2, 28), _day(8, 28), True),
        (
            datetime(2025, 8, 31, 12, tzinfo=UTC),
            datetime(2026, 2, 28, 12, tzinfo=UTC),
            True,
        ),  # no 31 February
        (datetime(2025, 8, 31, 12, tzinfo=UTC), datetime(2026, 3, 1, 12, tzinfo=UTC), False),
    ],
)
def test_six_calendar_months_not_180_days(db, first, second, found):
    _incident(db, first)
    _incident(db, second)
    assert bool(repeat_service.check(db, now=NOW).proposed) is found


def test_six_months_between_the_incidents_not_before_the_check(db):
    """Closed late, two incidents from last winter are still found."""
    _incident(db, datetime(2025, 11, 3, 12, tzinfo=UTC))
    _incident(db, datetime(2025, 12, 9, 12, tzinfo=UTC))
    assert len(repeat_service.check(db, now=NOW).proposed) == 1


def test_incidents_that_do_not_belong_together_are_left_alone(db):
    _incident(db, _day(4, 2), "failed_change")
    _incident(db, _day(5, 2), "software_fault")
    _incident(db, _day(6, 2), "not_established")  # nobody knows, so not the same cause
    _incident(db, _day(6, 3), "not_established")
    _incident(db, _day(6, 4), None)  # closed before Corvin asked
    _incident(db, _day(6, 5), None)
    result = repeat_service.check(db, now=NOW)
    assert result.proposed == [] and result.undecided == []


def test_together_they_must_meet_the_criteria(db):
    for month in (4, 5):
        _incident(db, _day(month, 2), affected_clients_pct=2, economic_impact_amount_eur=1000)
    assert repeat_service.check(db, now=NOW).proposed == []


def test_an_incident_that_was_major_itself_is_not_a_repeat(db):
    """Article 8(2) is about incidents that are not major individually."""
    _incident(db, _day(4, 2), affected_clients_pct=30, economic_impact_amount_eur=900000)
    _incident(db, _day(5, 2))
    assert repeat_service.check(db, now=NOW).proposed == []


def test_missing_facts_are_reported_not_passed_over(db):
    _incident(db, _day(4, 2), economic_impact_amount_eur=None)
    second = _incident(db, _day(5, 2))
    result = repeat_service.check(db, now=NOW)
    assert result.proposed == []
    (group,) = result.undecided
    assert group["root_cause"] == "failed_change" and second.id in group["incidents"]
    assert group["missing"] == ["economic_impact_amount_eur"]
    assert _checked(db)[0].payload["undecided"] == [group]


def test_known_facts_can_settle_it_without_the_missing_ones(db):
    _incident(db, _day(4, 2), incident_duration_hours=None)
    _incident(db, _day(5, 2))
    (combined,) = repeat_service.check(db, now=NOW).proposed
    assert combined.facts["incident_duration_hours"] == 5  # at least


# --- every month, and only for who it applies to -----------------------------------------


def test_it_runs_once_in_each_calendar_month(db):
    assert repeat_service.run_due(db, now=datetime(2026, 8, 31, 22, tzinfo=UTC)) is not None
    assert repeat_service.run_due(db, now=datetime(2026, 8, 31, 23, tzinfo=UTC)) is None
    assert repeat_service.run_due(db, now=datetime(2026, 9, 1, 1, tzinfo=UTC)) is not None
    assert repeat_service.run_due(db, now=datetime(2026, 9, 30, 1, tzinfo=UTC)) is None
    # Corvin was off for a month: it runs as soon as it is back.
    assert repeat_service.run_due(db, now=datetime(2026, 11, 20, 1, tzinfo=UTC)) is not None
    assert len(_checked(db)) == 3
    assert _checked(db)[0].actor_label == "system"


@pytest.mark.parametrize(
    "settings",
    [
        {"repeats_exempt": True},  # a microenterprise, or DORA Article 16(1)
        {"entity_type": "nis2_entity", "regimes": ["nis2"]},
        {"entity_type": "", "regimes": []},
    ],
)
def test_who_it_does_not_apply_to(db, settings):
    _bank(db, **settings)
    _incident(db, _day(4, 2))
    _incident(db, _day(5, 2))
    assert repeat_service.run_due(db, now=NOW) is None
    assert _checked(db) == []


def test_one_process_at_a_time(db):
    assert lease_service.acquire(db, lease_service.REPEAT_CHECK, timedelta(minutes=5), holder="another")
    assert repeat_service.run_due(db, now=NOW) is None


def test_the_background_job_runs_it(db):
    from app.main import _repeat_pass

    _repeat_pass()
    _repeat_pass()
    db.expire_all()
    assert len(_checked(db)) == 1


# --- a person decides --------------------------------------------------------------------


def test_the_same_incidents_are_proposed_once(db):
    _incident(db, _day(4, 2))
    _incident(db, _day(5, 2))
    assert len(repeat_service.check(db, now=NOW).proposed) == 1
    assert repeat_service.check(db, now=NOW).proposed == []


def test_an_incident_reported_in_one_combination_does_not_count_again(db):
    _incident(db, _day(4, 2))
    _incident(db, _day(5, 2))
    (combined,) = repeat_service.check(db, now=NOW).proposed
    run = incident_service.latest_classification_run(combined)
    incident_service.confirm_classification(db, combined, run.id, _user(db, "analyst"))
    _incident(db, _day(6, 2))
    assert repeat_service.check(db, now=NOW).proposed == []
    _incident(db, _day(7, 2))  # two new ones are a new pair
    (again,) = repeat_service.check(db, now=NOW).proposed
    assert len(again.combines) == 2


def _dismiss(client, incident_id, role="compliance", **body):
    body = {
        "root_cause": "failed_change",
        "exception": "not_a_repeat",
        "justification": "The April change was fine; its supplier had an outage.",
        **body,
    }
    return client.post(f"/api/incidents/{incident_id}/close", json=body, headers=bearer(client, role))


def test_calling_them_no_repeat_takes_compliance_and_a_reason(app_client, db):
    """Closing the proposal undecided would drop a possible report, so it
    works like closing with open deadlines."""
    _incident(db, _day(4, 2))
    _incident(db, _day(5, 2))
    (combined,) = repeat_service.check(db, now=NOW).proposed
    plain = app_client.post(
        f"/api/incidents/{combined.id}/close",
        json={"root_cause": "failed_change"},
        headers=bearer(app_client, "compliance"),
    )
    assert plain.status_code == 409 and "Confirm or change" in plain.json()["detail"]["message"]
    assert _dismiss(app_client, combined.id, "analyst").status_code == 403
    assert _dismiss(app_client, combined.id, justification="no").status_code == 422
    resp = _dismiss(app_client, combined.id)
    assert resp.status_code == 200, resp.text
    assert resp.json()["closure_exception"] == "not_a_repeat"

    # The same incidents stay settled; a new one with that cause opens the question again.
    assert repeat_service.check(db, now=NOW).proposed == []
    _incident(db, _day(6, 2))
    (again,) = repeat_service.check(db, now=NOW).proposed
    assert len(again.combines) == 3


def test_that_reason_is_only_for_a_proposal(app_client, db):
    ordinary = _incident(db, _day(4, 2), affected_clients_pct=30, economic_impact_amount_eur=900000)
    ordinary.status = IncidentStatus.CONFIRMED
    db.commit()
    resp = _dismiss(app_client, ordinary.id)
    assert resp.status_code == 422 and "listed reasons" in resp.json()["detail"]


# --- what people see --------------------------------------------------------------------


def _login(client, role):
    client.cookies.clear()
    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})


def test_the_pages_link_the_incidents_both_ways(app_client, db):
    first, second = _incident(db, _day(4, 2)), _incident(db, _day(5, 2))
    (combined,) = repeat_service.check(db, now=NOW).proposed
    _login(app_client, "analyst")
    page = app_client.get(f"/incidents/{combined.id}").text
    for member in (first, second):
        assert f'href="/incidents/{member.id}"' in page and member.title in page
        assert f'href="/incidents/{combined.id}"' in app_client.get(f"/incidents/{member.id}").text
    assert "Article 8(2)" in page and "add up their figures" in page
    assert "the last of these incidents was detected" in page and "The sending system set it" not in page
    assert "specific cause" in page  # not only Corvin's broad category (2025/302 field 4.2)
    shown = app_client.get(f"/api/incidents/{combined.id}", headers=bearer(app_client, "analyst")).json()
    assert shown["combines"] == [first.id, second.id]
    assert app_client.get("/dashboard?view=signoff").text.count(combined.id) >= 1


def test_the_dashboard_says_when_it_last_ran_and_runs_it_now(app_client, db):
    _incident(db, _day(4, 2))
    _incident(db, _day(5, 2), economic_impact_amount_eur=None)
    _login(app_client, "analyst")
    page = app_client.get("/dashboard").text
    assert "Repeat incidents" in page and "Not checked yet" in page
    resp = app_client.post("/repeat-check", follow_redirects=False)
    assert resp.status_code == 303 and "No new repeat incidents" in unquote(resp.headers["location"])
    page = app_client.get("/dashboard").text
    assert "2 incidents compared" in page
    assert "Costs and losses" in page or "Economic impact" in page  # what is missing, in the form's words
    db.expire_all()
    assert _checked(db)[0].actor_label == _user(db, "analyst").display_label()


def test_nothing_is_shown_where_it_does_not_apply(app_client, db):
    _bank(db, repeats_exempt=True)
    _incident(db, _day(4, 2))
    _login(app_client, "analyst")
    assert "Repeat incidents" not in app_client.get("/dashboard").text
    resp = app_client.post("/repeat-check", follow_redirects=False)
    assert "does not apply" in unquote(resp.headers["location"])


def test_the_exemption_waits_for_a_second_person(app_client, db):
    """It switches a duty off, like taking a regime away (brief item C6)."""
    admin = bearer(app_client, "admin")
    resp = app_client.put("/api/config", json={"repeats_exempt": True}, headers=admin)
    assert resp.status_code == 422
    resp = app_client.put(
        "/api/config",
        json={"repeats_exempt": True, "reason": "We have nine employees and EUR 1.4 million turnover."},
        headers=admin,
    )
    assert resp.status_code == 202, resp.text
    assert app_client.get("/api/config", headers=admin).json()["repeats_exempt"] is False
    db.expire_all()
    check = db.scalars(select(Approval)).one()
    assert "repeat" in check.summary
    agreed = app_client.post(f"/api/approvals/{check.id}/approve", json={}, headers=_second_admin(app_client))
    assert agreed.status_code == 200, agreed.text
    assert app_client.get("/api/config", headers=admin).json()["repeats_exempt"] is True
