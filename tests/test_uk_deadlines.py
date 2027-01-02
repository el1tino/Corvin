"""The UK deadlines on an incident: what they run from, which changes need a
second person, what stays owed, what blocks closing and the reminders. The
arithmetic itself is in test_uk_clock.py.

The times lie in the past, before the rules start, because a time still to
come is refused. Such an incident gets the first version of the limits.
"""

from datetime import UTC, date, datetime, timedelta

import pytest
from conftest import (
    PASSWORD,
    USERS,
    approve_checks,
    bearer,
    classify_and_confirm,
    post_webhook,
    record_sent,
)
from test_duties import _agree
from test_phase0_baseline import _classify_and_confirm_at, _world
from test_reminders import FakeChannel

from app import laws
from app.audit.service import verify_full_trail
from app.config import Settings
from app.models import CustomerConfig, IncidentStatus, Role, User
from app.models.customer_config import SINGLETON_ID
from app.schemas.facts import deciding_facts
from app.services import (
    approval_service,
    clock_service,
    dashboard_service,
    deadline_service,
    draft_service,
    duty_service,
    incident_service,
    next_step_service,
    profile_service,
    reminder_service,
    timeline_service,
)
from app.services.uk_form_service import FORM as UK_FORM

DETECTED = datetime(2026, 10, 5, 8, 0, tzinfo=UTC)  # a Monday
NO_RISK = {"uk_consumer_harm": False, "uk_safety_soundness": False, "uk_market_risk": False}
# An outage that harms consumers, with no personal data in it.
OUTAGE = {
    "uk_service_disrupted": True,
    "uk_data_affected": False,
    **NO_RISK,
    "uk_consumer_harm": True,
    "personal_data_involved": False,
}
MINOR = {**OUTAGE, "uk_consumer_harm": False}
RESOLVED, PAYMENTS = "uk_resolved_at", "uk_payments_affected"
REASON = "The supplier's log shows that it was later than we first thought."
FIRST, UPDATE, FINAL = "uk_initial", "uk_intermediate", "uk_final"


def hour(n: float) -> datetime:
    return DETECTED + timedelta(hours=n)


def _started(db, facts=OUTAGE, *, firm="uk_bank", detected=DETECTED, aware=DETECTED, **config):
    return _world(
        db,
        facts,
        detected=detected,
        aware=aware,
        entity_type=firm,
        member_state="GB",
        regimes=laws.laws_of(firm),
        **config,
    )


def _confirmed(db, monkeypatch, facts=OUTAGE, *, at=2, **world):
    user, incident = _started(db, facts, **world)
    _classify_and_confirm_at(db, monkeypatch, incident, user, hour(at))
    return user, incident


def _again(db, monkeypatch, incident, user, facts, *, at):
    """The facts change and the decision is taken again."""
    incident_service.update_facts(db, incident, facts={**incident.facts, **facts}, actor=user)
    _classify_and_confirm_at(db, monkeypatch, incident, user, hour(at))
    _agree(db, incident)


def _due(incident) -> dict[str, datetime]:
    run = incident_service.latest_confirmed_run(incident)
    clock = clock_service.compute_incident_clocks(incident, run).get("uk_incident")
    return {d.label: d.due_at for d in clock.deadlines} if clock else {}


def _anchor(incident):
    run = incident_service.latest_confirmed_run(incident)
    return clock_service.compute_incident_clocks(incident, run)["uk_incident"].anchor_event


def _draft(db, incident, stage, user):
    config = db.get(CustomerConfig, SINGLETON_ID)
    return draft_service.generate_incident_draft(
        db, incident, config, framework="uk_incident", stage=stage, actor=user
    )


def _send(db, incident, stage, user, at):
    draft = record_sent(db, _draft(db, incident, stage, user), user, submitted_at=at)
    _agree(db, incident)
    return draft


def _resolve(db, incident, user, at, **kwargs):
    facts = {**incident.facts, RESOLVED: at.isoformat(timespec="seconds")}
    return incident_service.update_facts(db, incident, facts=facts, actor=user, **kwargs)


def _second_person(db):
    other = User(email="olga@x.io", full_name="Olga", hashed_password="x", role=Role.COMPLIANCE)
    db.add(other)
    db.commit()
    return other


def _owed(incident) -> list[str | None]:
    """Without the review after the incident, which test_post_incident_review.py covers."""
    duties = incident_service.open_duties(incident)
    return [duty.stage for duty in duties if duty.section != "post-incident"]


def _provisional(db, incident):
    return [
        p
        for p in clock_service.provisional_deadlines(incident, profile_service.governing(db, incident))
        if p.framework == "uk_incident"
    ]


# --- the first report ---------------------------------------------------------------


def test_the_first_report_runs_from_the_decision(db_session, monkeypatch):
    _, incident = _confirmed(db_session, monkeypatch, at=3)
    assert _due(incident) == {"First report": hour(27)}
    assert _anchor(incident) == "found_reportable"
    assert "reportable" in clock_service.ANCHOR_LABELS["found_reportable"]


def test_the_first_decision_that_it_is_reportable_counts(db_session, monkeypatch):
    """An incident first judged below every threshold escalates: the 24 hours
    run from the decision that it is reportable, and a later one changes nothing."""
    user, incident = _confirmed(db_session, monkeypatch, MINOR, at=2)
    _agree(db_session, incident)
    assert _due(incident) == {}
    _again(db_session, monkeypatch, incident, user, OUTAGE, at=30)
    assert _due(incident) == {"First report": hour(54)}
    _again(db_session, monkeypatch, incident, user, {**OUTAGE, "uk_market_risk": True}, at=40)
    assert _due(incident) == {"First report": hour(54)}


@pytest.mark.parametrize(
    "answer, due",
    [({}, 4), ({PAYMENTS: True}, 4), ({PAYMENTS: False}, 26)],
    ids=["nobody has said", "affected", "a person says not affected"],
)
def test_a_payment_service_provider_has_4_hours_unless_payments_are_not_affected(
    db_session, monkeypatch, answer, due
):
    """The owner's decision: while nobody has said, the earlier limit stands."""
    _, incident = _confirmed(
        db_session, monkeypatch, {**OUTAGE, **answer}, firm="uk_bank", uk_payment_services=True
    )
    assert _due(incident) == {"First report": hour(due)}


def test_the_question_about_payments_means_nothing_for_another_firm(db_session, monkeypatch):
    _, incident = _confirmed(db_session, monkeypatch, {**OUTAGE, PAYMENTS: True})
    assert _due(incident) == {"First report": hour(26)}


@pytest.mark.parametrize(
    "detected, aware, due, event",
    [
        (0, 1, 4, "detection"),
        (2, 1, 5, "awareness"),  # detected after they knew: one of the two is wrong
        (None, 1, 5, "awareness"),
        (1, None, 5, "detection"),
    ],
)
def test_the_earlier_of_detection_and_awareness_starts_the_4_hours(
    db_session, monkeypatch, detected, aware, due, event
):
    _, incident = _confirmed(
        db_session,
        monkeypatch,
        firm="uk_payment_firm",
        detected=None if detected is None else hour(detected),
        aware=None if aware is None else hour(aware),
    )
    assert _due(incident) == {"First report": hour(due)}
    assert _anchor(incident) == event


def test_without_any_time_the_4_hours_run_from_when_it_was_recorded(db_session, monkeypatch):
    """Never no deadline at all: that would hide what is owed."""
    _, incident = _confirmed(db_session, monkeypatch, firm="uk_payment_firm", detected=None, aware=None)
    assert _due(incident) == {"First report": incident.created_at + timedelta(hours=4)}
    assert _anchor(incident) == "recorded"


def test_no_uk_deadline_waits_for_an_awareness_time(db_session, monkeypatch):
    """The GDPR counts from awareness, the UK rules do not."""
    facts = {**OUTAGE, "personal_data_involved": True, "breach_likely_risk_to_individuals": True}
    _, incident = _confirmed(db_session, monkeypatch, facts, aware=None)
    run = incident_service.latest_confirmed_run(incident)
    assert list(clock_service.compute_incident_clocks(incident, run)) == ["uk_incident"]
    assert incident_service.deadlines_unknown(incident)  # the GDPR's
    row = dashboard_service.build_row(incident, hour(3), {})
    assert row.next_action.label == "Set the awareness time to start the clocks"
    gaps = [g.text for g in next_step_service.for_incident(incident, hour(3), {}).missing]
    assert "The awareness time: without it the GDPR deadline can't be worked out" in gaps


def test_a_uk_incident_without_personal_data_closes_without_an_awareness_time(db_session, monkeypatch):
    _, incident = _confirmed(db_session, monkeypatch, aware=None)
    assert not incident_service.deadlines_unknown(incident)


def test_an_eu_incident_has_no_uk_deadline(db_session, monkeypatch):
    user, incident = _world(
        db_session, OUTAGE, entity_type="credit_institution", member_state="FI", regimes=["dora", "gdpr"]
    )
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(2))
    assert _due(incident) == {} and _owed(incident) == []


# --- before the decision ---------------------------------------------------------------


def test_before_the_decision_only_a_payment_firm_sees_a_deadline(db_session):
    _, incident = _started(db_session, firm="uk_payment_firm", aware=hour(1))
    [first] = _provisional(db_session, incident)
    assert first.deadline.due_at == hour(4) and first.deadline.provisional
    assert first.anchor_event == "detection"


def test_before_the_decision_another_firm_is_told_to_decide(db_session):
    _, incident = _started(db_session)
    assert _provisional(db_session, incident) == []
    profile = profile_service.governing(db_session, incident)
    assert "as soon as you can" in clock_service.decide_first(incident, profile).text


def test_the_provisional_4_hours_need_no_awareness_or_detection_time(db_session):
    _, incident = _started(db_session, firm="uk_payment_firm", detected=None, aware=None)
    [first] = _provisional(db_session, incident)
    assert first.deadline.due_at == incident.created_at + timedelta(hours=4)
    assert first.anchor_event == "recorded"


def test_a_decision_nobody_has_checked_keeps_the_provisional_4_hours(db_session, monkeypatch):
    _, incident = _confirmed(db_session, monkeypatch, MINOR, firm="uk_payment_firm")
    assert [p.deadline.due_at for p in _provisional(db_session, incident)] == [hour(4)]
    _agree(db_session, incident)
    assert _provisional(db_session, incident) == []


# --- the final report --------------------------------------------------------------------


THIRTIETH = datetime(2026, 11, 17, 23, 59, tzinfo=UTC)  # of a Tuesday, 6 October
SIXTIETH = date(2027, 1, 5)


def test_the_final_report_counts_from_the_day_it_was_resolved(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    _send(db_session, incident, "uk_initial", user, hour(3))
    _resolve(db_session, incident, user, hour(4))
    _send(db_session, incident, "uk_intermediate", user, hour(5))
    step = next_step_service.for_incident(incident, hour(6), incident.regulatory_profile)
    assert step.milestone == "FCA/PRA final report"
    assert (step.anchor_event, step.anchor_at) == (None, hour(4))


def test_the_final_deadline_appears_once_it_is_resolved(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    assert "Final report" not in _due(incident)
    versions = len(deadline_service.history(db_session, incident))
    assert _resolve(db_session, incident, user, hour(26)) is None
    assert _due(incident)["Final report"] == THIRTIETH
    history = deadline_service.history(db_session, incident)
    assert len(history) == versions + 1
    assert "FCA/PRA final report due 2026-11-17 23:59 UTC" in history[-1].summary


def test_a_firm_that_sends_the_short_report_owes_nothing_more(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, firm="uk_fca_firm")
    _resolve(db_session, incident, user, hour(26))
    assert list(_due(incident)) == ["First report"]
    _send(db_session, incident, FIRST, user, hour(5))
    assert _owed(incident) == []
    incident_service.close_incident(db_session, incident, actor=user, root_cause="software_fault")
    assert incident.status is IncidentStatus.CLOSED


# --- a change that moves a deadline later ---------------------------------------------------


def test_a_later_time_of_resolution_waits_for_a_second_person(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    _resolve(db_session, incident, user, hour(26))
    with pytest.raises(approval_service.ApprovalReasonError, match="final report"):
        _resolve(db_session, incident, user, hour(74))
    facts = {**incident.facts, RESOLVED: hour(74).isoformat(timespec="seconds"), "uk_market_risk": None}
    check = incident_service.update_facts(db_session, incident, facts=facts, actor=user, reason=REASON)
    assert check.kind == approval_service.KIND_TIMESTAMPS and check.payload["frameworks"] == ["uk_incident"]
    assert "resolved" in check.summary.lower() and "resolved" in approval_service.what(check)
    # The other facts are saved, the time is not.
    assert incident.facts[RESOLVED].startswith("2026-10-06") and incident.facts["uk_market_risk"] is None
    assert _due(incident)["Final report"] == THIRTIETH
    _agree(db_session, incident)
    assert incident.facts[RESOLVED].startswith("2026-10-08")
    assert _due(incident)["Final report"] == THIRTIETH + timedelta(days=2)


def test_an_earlier_time_of_resolution_applies_at_once(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    _resolve(db_session, incident, user, hour(74))
    assert _resolve(db_session, incident, user, hour(26)) is None
    assert _due(incident)["Final report"] == THIRTIETH


def test_taking_the_time_of_resolution_away_waits_too(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    _resolve(db_session, incident, user, hour(26))
    facts = {k: v for k, v in incident.facts.items() if k != RESOLVED}
    check = incident_service.update_facts(db_session, incident, facts=facts, actor=user, reason=REASON)
    assert "would no longer be due" in " ".join(check.payload["effects"])
    assert _due(incident)["Final report"] == THIRTIETH
    _agree(db_session, incident)
    assert RESOLVED not in incident.facts and "Final report" not in _due(incident)


def test_saying_that_payments_are_not_affected_waits_once_it_is_reportable(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, firm="uk_payment_firm")
    facts = {**incident.facts, PAYMENTS: False}
    check = incident_service.update_facts(db_session, incident, facts=facts, actor=user, reason=REASON)
    assert check is not None and "payment" in check.summary
    assert _due(incident) == {"First report": hour(4)}
    _agree(db_session, incident)
    assert _due(incident) == {"First report": hour(26)}
    # Back to the earlier limit at once.
    assert (
        incident_service.update_facts(
            db_session, incident, facts={**incident.facts, PAYMENTS: True}, actor=user
        )
        is None
    )
    assert _due(incident) == {"First report": hour(4)}
    # It is no threshold, so the classification still stands.
    assert incident.review_opened_at is None
    latest = incident_service.latest_classification_run(incident)
    assert deciding_facts(latest.facts_snapshot) == deciding_facts(incident.facts)


def test_a_disagreement_leaves_the_earlier_deadline(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, firm="uk_payment_firm")
    facts = {**incident.facts, PAYMENTS: False}
    check = incident_service.update_facts(db_session, incident, facts=facts, actor=user, reason=REASON)
    other = _second_person(db_session)
    approval_service.reject(db_session, check, actor=other, note="The card payments were down too.")
    assert PAYMENTS not in incident.facts and _due(incident) == {"First report": hour(4)}


def test_facts_from_a_repeat_alert_cannot_move_a_deadline_later(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, firm="uk_payment_firm")
    incident.fact_proposal = {
        "facts": {PAYMENTS: False, "uk_consumer_harm": False},
        "source": "webhook:siem",
        "received_at": hour(3).isoformat(),
    }
    db_session.commit()
    with pytest.raises(incident_service.IncidentInputError, match="Edit facts"):
        incident_service.accept_fact_proposal(db_session, incident, user)
    db_session.refresh(incident)
    assert incident.fact_proposal and PAYMENTS not in incident.facts


def test_correcting_the_firm_type_so_that_a_deadline_ends_waits(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, firm="uk_payment_firm")
    _resolve(db_session, incident, user, hour(26))
    run = incident_service.latest_confirmed_run(incident)
    small = {**incident.regulatory_profile, "entity_type": "uk_fca_firm"}
    moves = clock_service.deadline_changes(incident, run, profile=small)
    assert [(m.looser, "no longer" in m.text) for m in moves] == [(True, False), (True, True)]


# --- a final report after 30 working days ------------------------------------------------------


def _late(
    db, incident, user, day=date(2026, 12, 11), reason="The supplier's root cause report is not in yet."
):
    return incident_service.put_off_final_report(db, incident, expected_on=day, reason=reason, actor=user)


def test_a_later_final_report_needs_a_reason_a_date_and_a_second_person(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    _resolve(db_session, incident, user, hour(26))
    with pytest.raises(approval_service.ApprovalReasonError):
        _late(db_session, incident, user, reason="Too soon")
    check = _late(db_session, incident, user)
    assert "11 December 2026" in check.summary
    assert _due(incident)["Final report"] == THIRTIETH  # until someone agrees
    assert approval_service.blocking(incident) == [check]
    _agree(db_session, incident)
    assert _due(incident)["Final report"] == datetime(2026, 12, 11, 23, 59, tzinfo=UTC)
    assert verify_full_trail(db_session).ok
    assert "2026-12-11" in deadline_service.history(db_session, incident)[-1].summary


def test_a_disagreement_keeps_the_30_working_days(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    _resolve(db_session, incident, user, hour(26))
    other = _second_person(db_session)
    approval_service.reject(
        db_session, _late(db_session, incident, user), actor=other, note="The report came in yesterday."
    )
    assert _due(incident)["Final report"] == THIRTIETH


@pytest.mark.parametrize(
    "day, words",
    [(date(2026, 11, 17), "after 17 November 2026"), (date(2027, 1, 6), "5 January 2027 at the latest")],
)
def test_the_later_date_lies_between_30_and_60_working_days(db_session, monkeypatch, day, words):
    user, incident = _confirmed(db_session, monkeypatch)
    _resolve(db_session, incident, user, hour(26))
    with pytest.raises(incident_service.IncidentInputError, match=words):
        _late(db_session, incident, user, day)
    assert _late(db_session, incident, user, SIXTIETH).is_open


def test_only_a_resolved_incident_has_a_final_report_to_put_off(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    with pytest.raises(incident_service.IncidentInputError, match="resolved"):
        _late(db_session, incident, user)
    _resolve(db_session, incident, user, hour(26))
    _send(db_session, incident, FINAL, user, hour(30))
    with pytest.raises(incident_service.IncidentInputError, match="sent"):
        _late(db_session, incident, user)


# --- what is owed without a number of hours ------------------------------------------------------


def test_it_is_owed_to_say_when_it_was_resolved(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    [duty] = incident_service.open_duties(incident)
    assert duty.stage is None and duty.section == "facts" and "resolved" in duty.what
    with pytest.raises(incident_service.ClosureBlockedError, match="resolved"):
        incident_service.close_incident(db_session, incident, actor=user, root_cause="software_fault")
    _resolve(db_session, incident, user, hour(26))
    assert _owed(incident) == []


def test_an_erased_incident_is_not_asked_when_it_was_resolved(db_session, monkeypatch):
    _, incident = _confirmed(db_session, monkeypatch)
    incident.erased_at = hour(50)
    assert _owed(incident) == []


def test_an_update_is_owed_when_it_is_resolved_after_the_first_report(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    _send(db_session, incident, FIRST, user, hour(5))
    _resolve(db_session, incident, user, hour(26))
    assert _owed(incident) == [UPDATE]
    with pytest.raises(incident_service.ClosureBlockedError, match="update"):
        incident_service.close_incident(db_session, incident, actor=user, root_cause="software_fault")
    _send(db_session, incident, UPDATE, user, hour(27))
    assert _owed(incident) == []
    # An update is no deadline: only the final report is left.
    run = incident_service.latest_confirmed_run(incident)
    clocks = clock_service.compute_incident_clocks(incident, run)
    assert [o.stage for o in clock_service.outstanding_deadlines(incident, clocks)] == [FINAL]


def test_no_update_is_owed_when_it_was_resolved_before_the_first_report(db_session, monkeypatch):
    """The first report says so, and the final one follows (FG26/3 7.12)."""
    user, incident = _confirmed(db_session, monkeypatch)
    _resolve(db_session, incident, user, hour(3))
    _send(db_session, incident, FIRST, user, hour(5))
    assert _owed(incident) == []


def test_a_first_report_that_said_it_was_open_still_needs_the_update(db_session, monkeypatch):
    """It was resolved before the report went out, but nobody knew then."""
    user, incident = _confirmed(db_session, monkeypatch)
    _send(db_session, incident, FIRST, user, hour(5))
    _resolve(db_session, incident, user, hour(4))
    assert _owed(incident) == [UPDATE]


def test_the_final_report_settles_an_update_too(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    _send(db_session, incident, FIRST, user, hour(5))
    _resolve(db_session, incident, user, hour(26))
    _send(db_session, incident, FINAL, user, hour(27))
    assert _owed(incident) == [] and incident_service.open_obligations(incident) == []
    incident_service.close_incident(db_session, incident, actor=user, root_cause="software_fault")
    assert incident.status is IncidentStatus.CLOSED


def test_a_threshold_met_after_the_report_is_an_update(db_session, monkeypatch):
    """FG26/3 7.10: the incident now meets another threshold."""
    user, incident = _confirmed(db_session, monkeypatch)
    _send(db_session, incident, FIRST, user, hour(5))
    _again(db_session, monkeypatch, incident, user, {"uk_safety_soundness": True}, at=8)
    assert _owed(incident) == [UPDATE, None]
    assert "threshold" in incident_service.open_duties(incident)[0].what
    _send(db_session, incident, UPDATE, user, hour(9))
    assert _owed(incident) == [None]
    # A threshold no longer met is not one.
    _again(db_session, monkeypatch, incident, user, {"uk_safety_soundness": False}, at=12)
    assert _owed(incident) == [None]


@pytest.mark.parametrize(
    "firm, reported, later",
    [
        # Both were told while nobody had said whose soundness is at risk.
        (
            "uk_bank",
            {"uk_consumer_harm": False, "uk_safety_soundness": True},
            {"uk_own_soundness_at_risk": False},
        ),
        # The FCA's only threshold is no longer met.
        ("uk_insurer", {"uk_policyholder_risk": True}, {"uk_consumer_harm": False}),
    ],
)
def test_a_regulator_that_has_a_report_gets_the_later_ones_too(
    db_session, monkeypatch, firm, reported, later
):
    """Regulatory Reporting 25.3 and 25.4, SUP 15.18.8R and 15.18.9R."""
    user, incident = _confirmed(db_session, monkeypatch, {**OUTAGE, **reported}, firm=firm)
    assert "** FCA; PRA\n" in _send(db_session, incident, FIRST, user, hour(5)).content
    if "uk_consumer_harm" in later:
        _again(db_session, monkeypatch, incident, user, later, at=8)
    else:
        incident_service.update_facts(db_session, incident, facts={**incident.facts, **later}, actor=user)
    assert "** FCA; PRA\n" in _draft(db_session, incident, UPDATE, user).content


def test_the_firms_own_soundness_found_at_risk_after_the_report_is_an_update(db_session, monkeypatch):
    """FG26/3 7.16: the PRA gets the next phase of the same report."""
    own = "uk_own_soundness_at_risk"
    facts = {**OUTAGE, "uk_consumer_harm": False, "uk_safety_soundness": True, own: False}
    user, incident = _confirmed(db_session, monkeypatch, facts, firm="uk_bank")
    first = _send(db_session, incident, FIRST, user, hour(5))
    assert "** FCA\n" in first.content and _owed(incident) == [None]
    incident_service.update_facts(db_session, incident, facts={**incident.facts, own: True}, actor=user)
    assert _owed(incident) == [UPDATE, None]
    assert "the PRA must be told as well" in incident_service.open_duties(incident)[0].what
    update = _send(db_session, incident, UPDATE, user, hour(9))
    assert "** FCA; PRA\n" in update.content and _owed(incident) == [None]


@pytest.mark.parametrize("at_first", ["Unknown", None])
def test_an_origin_found_after_the_report_is_an_update(db_session, monkeypatch, at_first):
    """FG26/3 7.10: the firm identifies the origin. The first report may
    leave it out, so a blank counts like "Unknown"."""
    user, incident = _confirmed(db_session, monkeypatch)
    UK_FORM.save(db_session, incident, {"origin": at_first}, actor=user)
    _send(db_session, incident, FIRST, user, hour(5))
    UK_FORM.save(db_session, incident, {"severity": "High"}, actor=user)
    assert _owed(incident) == [None]
    UK_FORM.save(db_session, incident, {"origin": "Third Party"}, actor=user)
    assert _owed(incident) == [UPDATE, None]
    assert "the origin is now known" in incident_service.open_duties(incident)[0].what
    _send(db_session, incident, UPDATE, user, hour(9))
    assert _owed(incident) == [None]


def test_saving_the_same_origin_again_asks_for_one_update(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    _send(db_session, incident, FIRST, user, hour(5))
    for answers in (
        {"origin": "Internal"},
        {"origin": "Internal"},
        {"origin": "External"},
        {"severity": "Low"},
    ):
        UK_FORM.save(db_session, incident, answers, actor=user)
        assert _owed(incident) == [UPDATE, None]
    _send(db_session, incident, UPDATE, user, hour(9))
    UK_FORM.save(db_session, incident, {"origin": "External"}, actor=user)
    assert _owed(incident) == [None]


def test_an_origin_the_regulators_know_is_not_one(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    UK_FORM.save(db_session, incident, {"origin": "External"}, actor=user)
    assert UPDATE not in _owed(incident)  # nothing was sent yet
    _send(db_session, incident, FIRST, user, hour(5))
    assert _owed(incident) == [None]
    # It is put right in the next report. Nothing new was found out.
    UK_FORM.save(db_session, incident, {"origin": "Unknown"}, actor=user)
    assert _owed(incident) == [None]


def test_the_final_report_settles_an_origin_too(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    _send(db_session, incident, FIRST, user, hour(5))
    _resolve(db_session, incident, user, hour(26))
    UK_FORM.save(db_session, incident, {"origin": "Internal"}, actor=user)
    [duty] = [d for d in incident_service.open_duties(incident) if d.stage == UPDATE]
    assert duty.what.endswith(": the incident is resolved and the origin is now known")
    _send(db_session, incident, FINAL, user, hour(27))
    assert _owed(incident) == []


def test_an_origin_means_nothing_for_the_short_report(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, firm="uk_fca_firm")
    _send(db_session, incident, FIRST, user, hour(5))
    UK_FORM.save(db_session, incident, {"origin": "Internal"}, actor=user)
    assert _owed(incident) == []


def test_an_origin_means_nothing_once_it_is_not_reportable(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    _send(db_session, incident, FIRST, user, hour(5))
    UK_FORM.save(db_session, incident, {"origin": "Internal"}, actor=user)
    _again(db_session, monkeypatch, incident, user, {"uk_consumer_harm": False}, at=8)
    assert UPDATE not in _owed(incident)  # the withdrawal is owed instead


def test_withdrawing_a_detailed_report_means_finalising_it(db_session, monkeypatch):
    """PS26/2 chapter 2: an enhanced reporting firm withdraws by finalising."""
    user, incident = _confirmed(db_session, monkeypatch)
    _send(db_session, incident, FIRST, user, hour(5))
    _again(db_session, monkeypatch, incident, user, MINOR, at=8)
    [duty] = incident_service.open_duties(incident)
    assert duty.stage == FINAL and "withdraw" in duty.what.lower()
    _send(db_session, incident, FINAL, user, hour(9))
    assert _owed(incident) == []


def test_withdrawing_a_short_report_is_a_call_to_the_supervisor(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, firm="uk_fca_firm")
    run = incident_service.latest_confirmed_run(incident)
    assert duty_service.uk_withdrawal_note(incident, run) is None
    _send(db_session, incident, FIRST, user, hour(5))
    _again(db_session, monkeypatch, incident, user, MINOR, at=8)
    assert _owed(incident) == []
    run = incident_service.latest_confirmed_run(incident)
    assert "supervisor" in duty_service.uk_withdrawal_note(incident, run)


def test_an_incident_reportable_again_after_its_withdrawal_starts_over(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    _send(db_session, incident, FIRST, user, hour(5))
    _again(db_session, monkeypatch, incident, user, MINOR, at=8)
    _send(db_session, incident, FINAL, user, hour(9))
    _again(db_session, monkeypatch, incident, user, OUTAGE, at=12)
    assert _due(incident) == {"First report": hour(36)}
    assert [o.deadline.label for o in incident_service.open_obligations(incident)] == ["First report"]
    assert _owed(incident) == [None]  # no update on a report that was withdrawn


def test_an_incident_never_reported_needs_no_withdrawal(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    _again(db_session, monkeypatch, incident, user, MINOR, at=8)
    assert _owed(incident) == []


# --- what can be drafted ------------------------------------------------------------------------


def test_each_report_is_offered_when_it_makes_sense(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)

    def offered():
        run = incident_service.latest_confirmed_run(incident)
        return duty_service.available_stages(incident, run)["uk_incident"]

    assert offered() == [FIRST]
    with pytest.raises(draft_service.DraftNotAllowedError, match="first report"):
        _draft(db_session, incident, UPDATE, user)
    with pytest.raises(draft_service.DraftNotAllowedError, match="resolved"):
        _draft(db_session, incident, FINAL, user)
    _send(db_session, incident, FIRST, user, hour(5))
    assert offered() == [FIRST, UPDATE]
    _resolve(db_session, incident, user, hour(26))
    assert offered() == [FIRST, UPDATE, FINAL]


def test_a_short_report_firm_is_offered_one_report(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, firm="uk_fca_firm")
    _resolve(db_session, incident, user, hour(3))
    _send(db_session, incident, FIRST, user, hour(5))
    for stage in (UPDATE, FINAL):
        with pytest.raises(draft_service.DraftNotAllowedError, match="one short report"):
            _draft(db_session, incident, stage, user)


# --- reminders ----------------------------------------------------------------------------------


def _remind(db, now):
    channel = FakeChannel()
    reminder_service.send_due_reminders(db, [channel], now=now, settings=Settings())
    return channel.sent


def test_a_day_without_a_decision_is_a_reminder(db_session, monkeypatch):
    user, incident = _started(db_session)
    incident.awareness_confirmed_by_id = user.id
    db_session.commit()
    told = [text for _, text in _remind(db_session, hour(23.5))]
    assert not any("FCA/PRA" in text for text in told)
    [(subject, text)] = [m for m in _remind(db_session, hour(24.5)) if "FCA/PRA" in m[0]]
    assert "not decided" in subject and "overdue" not in subject + text and "due" not in subject
    assert "Corvin's own reminder" in text and "no time limit" in text
    # Once.
    assert not [m for m in _remind(db_session, hour(30)) if "FCA/PRA" in m[0]]


@pytest.mark.parametrize("facts", [OUTAGE, MINOR])
def test_a_decision_in_time_needs_no_such_reminder(db_session, monkeypatch, facts):
    user, incident = _confirmed(db_session, monkeypatch, facts)
    _agree(db_session, incident)
    assert not [s for s, _ in _remind(db_session, hour(24.5)) if "not decided" in s]


def test_a_payment_firm_is_warned_before_the_provisional_4_hours(db_session):
    _started(db_session, firm="uk_payment_firm", detected=DETECTED, aware=None)
    sent = [s for s, _ in _remind(db_session, hour(1))]
    assert any("provisional deadline" in s for s in sent)
    # And told that the awareness time is missing, which only the GDPR needs.
    assert any("no awareness time" in s for s in sent)
    assert not [s for s, _ in _remind(db_session, hour(25)) if "not decided" in s]


def test_a_uk_deadline_is_warned_about_without_an_awareness_time(db_session, monkeypatch):
    _confirmed(db_session, monkeypatch, aware=None)
    assert any("FCA/PRA first report" in s for s, _ in _remind(db_session, hour(25)))


def _gap_texts(incident):
    profile = {"entity_type": "uk_bank", "member_state": "GB", "regimes": laws.laws_of("uk_bank")}
    return [g.text for g in next_step_service.for_incident(incident, hour(3), profile, None).missing]


def test_only_the_gdpr_asks_a_uk_firm_for_the_awareness_time(db_session):
    _, incident = _started(db_session, aware=None)
    assert "The awareness time: without it the GDPR deadline can't be worked out" in _gap_texts(incident)
    [body] = [b for s, b in _remind(db_session, hour(1)) if "no awareness time" in s]
    assert "GDPR" in body and "no deadline clocks" not in body


def test_nothing_asks_for_it_once_the_gdpr_wants_no_report(db_session, monkeypatch):
    _, incident = _confirmed(db_session, monkeypatch, aware=None)
    assert not [text for text in _gap_texts(incident) if "awareness" in text]
    assert not [s for s, _ in _remind(db_session, hour(3)) if "awareness" in s]


# --- pages and API -------------------------------------------------------------------------------


def _start(client, **settings):
    values = {"entity_type": "uk_bank", "member_state": "GB", **settings}
    resp = client.patch("/api/config", json=values, headers=bearer(client, "admin"))
    assert resp.status_code == 200, resp.text
    client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})


def _alert(client, facts=OUTAGE, **kwargs):
    alert = {
        "title": "App outage",
        "detected_at": DETECTED.isoformat(),
        "awareness_at": DETECTED.isoformat(),
        "facts": facts,
    }
    return post_webhook(client, alert, **kwargs)["id"]


def _page(client, incident_id):
    return " ".join(client.get(f"/incidents/{incident_id}").text.split())


def _get(client, incident_id):
    return client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "compliance")).json()


def test_the_page_says_to_decide_and_then_what_is_due(app_client):
    _start(app_client)
    incident_id = _alert(app_client)
    before = _page(app_client, incident_id)
    assert "as soon as you can" in before and "uk_incident" not in before.split("<form")[0]
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    page = _page(app_client, incident_id)
    assert "First report" in page and "the decision that it is reportable" in page
    assert "significant change" in page  # when an update is owed, with examples
    clock = _get(app_client, incident_id)["clocks"]["frameworks"]["uk_incident"]
    assert clock["anchor_event"] == "found_reportable" and len(clock["deadlines"]) == 1
    assert app_client.get("/dashboard").status_code == 200


def test_putting_the_final_report_off_on_the_page_and_through_the_api(app_client):
    _start(app_client)
    incident_id = _alert(app_client, {**OUTAGE, RESOLVED: hour(26).isoformat()})
    headers = bearer(app_client, "compliance")
    classify_and_confirm(app_client, incident_id, headers)
    assert "expected-final" in _page(app_client, incident_id)
    url = f"/incidents/{incident_id}/later-final"
    bad = app_client.post(url, data={"expected_on": "soon", "reason": REASON}, follow_redirects=False)
    assert "err=" in bad.headers["location"]
    good = {"expected_on": "2026-12-11", "reason": "The supplier's root cause report is not in yet."}
    resp = app_client.post(url, data=good, follow_redirects=False)
    assert "msg=" in resp.headers["location"]
    page = _page(app_client, incident_id)
    assert "11 December 2026" in page and "expected-final" not in page  # asked once
    assert "Expected day of the final report unset to 11 December 2026" in page
    assert approve_checks(app_client, incident_id)["uk_final_expected_on"] == "2026-12-11"
    assert "FG26/3" in _page(app_client, incident_id)
    resp = app_client.post(f"/api{url}", json={**good, "expected_on": "2026-12-18"}, headers=headers)
    assert resp.status_code == 202, resp.text
    resp = app_client.post(f"/api{url}", json={**good, "expected_on": "2027-06-18"}, headers=headers)
    assert resp.status_code == 422 and "60 working days" in resp.text


def test_a_held_answer_is_told_on_the_page_and_through_the_api(app_client):
    _start(app_client, entity_type="uk_payment_firm")
    incident_id = _alert(app_client)
    headers = bearer(app_client, "compliance")
    classify_and_confirm(app_client, incident_id, headers)
    facts = {**OUTAGE, PAYMENTS: False}
    url = f"/api/incidents/{incident_id}/facts"
    assert app_client.patch(url, json={"facts": facts}, headers=headers).status_code == 422
    resp = app_client.patch(url, json={"facts": facts, "reason": REASON}, headers=headers)
    assert resp.status_code == 202 and resp.json()["facts"].get(PAYMENTS) is None
    assert "answer on payment services" in _page(app_client, incident_id)


def test_the_page_asks_for_a_new_run_only_when_the_decision_depends_on_it(app_client):
    _start(app_client)
    incident_id = _alert(app_client)
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    form = {"uk_service_disrupted": "yes", "uk_data_affected": "no", "uk_consumer_harm": "yes"}
    form |= {"uk_safety_soundness": "no", "uk_market_risk": "no", "personal_data_involved": "no"}
    form |= {"detected_at": "2026-10-05T08:00", "awareness_at": "2026-10-05T08:00", "time_zone": "UTC"}
    url = f"/incidents/{incident_id}/facts"
    saved = app_client.post(url, data={**form, RESOLVED: "2026-10-06T10:00"})
    assert "Facts updated" in saved.text and "Re-run classification" not in saved.text
    assert _get(app_client, incident_id)["facts"][RESOLVED]


def test_the_deadline_line_names_what_the_uk_clock_runs_from(db_session, monkeypatch):
    _, incident = _confirmed(db_session, monkeypatch)
    run = incident_service.latest_confirmed_run(incident)
    clocks = clock_service.compute_incident_clocks(incident, run)
    points = timeline_service.for_incident(incident, clocks, [], hour(3))
    assert [p.label for p in points] == ["Found reportable", "Now", "FCA/PRA first report"]


def test_the_rules_page_shows_the_uk_limits(app_client):
    _start(app_client)
    page = " ".join(app_client.get("/rules").text.split())
    assert "30 working days" in page and "SUP 15.18.8R" in page


def test_confirming_needs_no_reason_to_be_reportable(db_session, monkeypatch):
    """A reason is asked only for a decision against a report."""
    user, incident = _started(db_session)
    run = incident_service.run_classification(db_session, incident, user)
    incident_service.confirm_classification(db_session, incident, run.id, user)
    assert not approval_service.blocking(incident)
