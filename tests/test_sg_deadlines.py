"""MAS's rules on an incident: when it must be told, the deadlines before and
after the decision, a later time of discovery, a later day for the final
report, what blocks closing and the reminders. The arithmetic is in
test_mas_clock.py, the phone call in test_mas_call.py.

The times lie in the past, because a time still to come is refused.
"""

import re
from datetime import UTC, date, datetime, timedelta

import pytest
from conftest import DEMO_WEBHOOK_PAYLOAD, PASSWORD, USERS, bearer, post_webhook
from test_duties import _agree
from test_fallback_forms import pack
from test_phase0_baseline import _classify_and_confirm_at, _world
from test_reminders import FakeChannel

from app import laws
from app.config import Settings
from app.models import IncidentStatus
from app.rules_engine import evaluate_framework
from app.services import (
    approval_service,
    clock_service,
    dashboard_service,
    incident_service,
    next_step_service,
    profile_service,
    reminder_service,
    rules_service,
    timeline_service,
)
from app.services.approval_service import ApprovalReasonError
from app.services.incident_service import IncidentInputError

DETECTED = datetime(2026, 10, 5, 2, 0, tzinfo=UTC)  # a Monday, 10:00 in Singapore
EVENT, OPERATIONS, CUSTOMERS = "mas_system_or_security", "mas_operations_impact", "mas_customer_impact"
OUTAGE = {EVENT: True, OPERATIONS: False, CUSTOMERS: True}
MINOR = {EVENT: True, OPERATIONS: False, CUSTOMERS: False}
REASON = "One cash machine was down until noon, when the whole network followed."
CALL, INITIAL, FINAL = "Phone call", "Initial report", "Final report"


def hour(n: float) -> datetime:
    return DETECTED + timedelta(hours=n)


def _started(db, facts=OUTAGE, *, firm="sg_bank", detected=DETECTED, aware=None, **config):
    return _world(
        db,
        facts,
        detected=detected,
        aware=aware,
        entity_type=firm,
        member_state="SG",
        regimes=laws.laws_of(firm),
        **config,
    )


def _confirmed(db, monkeypatch, facts=OUTAGE, *, at=2, **world):
    user, incident = _started(db, facts, **world)
    _classify_and_confirm_at(db, monkeypatch, incident, user, hour(at))
    return user, incident


def _due(incident) -> dict[str, datetime]:
    run = incident_service.latest_confirmed_run(incident)
    clock = clock_service.compute_incident_clocks(incident, run).get("mas_incident")
    return {d.label: d.due_at for d in clock.deadlines} if clock else {}


def _provisional(db, incident) -> dict[str, datetime]:
    found = clock_service.provisional_deadlines(incident, profile_service.governing(db, incident))
    return {p.deadline.label: p.deadline.due_at for p in found if p.framework == "mas_incident"}


def _kinds(db, incident, now):
    channel = FakeChannel()
    reminder_service.send_due_reminders(db, [channel], now=now, settings=Settings(_env_file=None))
    return channel.sent


# --- must MAS be told? ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("event", "operations", "customers", "result"),
    [
        (True, True, False, "reportable"),
        (True, False, True, "reportable"),
        (True, True, None, "reportable"),
        (True, False, False, "not_reportable"),
        (False, True, True, "not_reportable"),
        (False, None, None, "not_reportable"),
        (True, False, None, "needs_human_input"),
        (None, True, True, "needs_human_input"),
    ],
)
def test_an_incident_is_reportable_for_what_it_is_and_what_it_does(event, operations, customers, result):
    """Notice FSM-N05, paragraph 2, "relevant incident"."""
    answers = {EVENT: event, OPERATIONS: operations, CUSTOMERS: customers}
    (ruleset,) = rules_service.RULESETS["mas_incident"]
    facts = {name: value for name, value in answers.items() if value is not None}
    assert evaluate_framework(facts, ruleset).result.value == result


def test_no_after_a_yes_to_the_first_question_needs_a_second_person(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, MINOR)
    assert _due(incident) == {}
    assert approval_service.contested_regimes(incident) == ["mas_incident"]
    assert _provisional(db_session, incident)[CALL] == hour(1)
    _agree(db_session, incident)
    assert _provisional(db_session, incident) == {}


# --- what the deadlines run from -------------------------------------------------------


def test_the_deadlines_show_from_the_first_minute_as_provisional(db_session):
    _, incident = _started(db_session, {})
    expected = {CALL: hour(1), INITIAL: hour(24), FINAL: hour(14 * 24)}
    assert _provisional(db_session, incident) == expected


def test_a_confirmed_incident_keeps_them(db_session, monkeypatch):
    """They run from discovery, not from the decision."""
    _, incident = _confirmed(db_session, monkeypatch, at=20)
    assert _due(incident) == {CALL: hour(1), INITIAL: hour(24), FINAL: hour(14 * 24)}
    assert _provisional(db_session, incident) == {}


@pytest.mark.parametrize(
    ("detected", "aware", "anchor"),
    [
        (DETECTED, None, DETECTED),
        (DETECTED, hour(-1), hour(-1)),  # nobody is aware of an incident before it is found
        (DETECTED, hour(3), DETECTED),
        (None, hour(3), hour(3)),
    ],
)
def test_the_earlier_of_detection_and_awareness_counts(db_session, monkeypatch, detected, aware, anchor):
    _, incident = _confirmed(db_session, monkeypatch, detected=detected, aware=aware, at=4)
    assert _due(incident)[CALL] == anchor + timedelta(hours=1)


def test_without_either_it_counts_from_when_it_was_recorded(db_session):
    _, incident = _started(db_session, detected=None)
    assert _provisional(db_session, incident)[CALL] == incident.created_at + timedelta(hours=1)


def test_a_firm_mas_does_not_regulate_has_none(db_session, monkeypatch):
    _, incident = _confirmed(db_session, monkeypatch, firm="sg_other")
    assert _due(incident) == {} and _provisional(db_session, incident) == {}


def test_nobody_is_asked_for_an_awareness_time(db_session, monkeypatch):
    _, incident = _confirmed(db_session, monkeypatch)
    assert not incident_service.deadlines_unknown(incident)
    assert clock_service.waits_for_awareness(incident, incident.regulatory_profile) is None


# --- found to be serious later ---------------------------------------------------------


@pytest.mark.parametrize("confirmed", [False, True])
def test_a_later_discovery_counts_once_a_second_person_agrees(db_session, monkeypatch, confirmed):
    """MAS FAQ A12 and A14; decided by the owner on 1 January 2027."""
    user, incident = _started(db_session)
    if confirmed:
        _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(3))
    due = (lambda: _due(incident)) if confirmed else (lambda: _provisional(db_session, incident))

    check = incident_service.record_discovery(
        db_session, incident, discovered_at=hour(2), actor=user, reason=REASON
    )
    assert check is not None and "time of discovery" in approval_service.what(check)
    assert due()[CALL] == hour(1)  # the earlier limits stand until then

    _agree(db_session, incident)
    assert due() == {CALL: hour(3), INITIAL: hour(26), FINAL: hour(2 + 14 * 24)}


def test_a_later_discovery_needs_a_reason(db_session):
    user, incident = _started(db_session)
    with pytest.raises(ApprovalReasonError):
        incident_service.record_discovery(db_session, incident, discovered_at=hour(2), actor=user, reason="")
    assert incident.mas_discovered_at is None and not incident.approvals


@pytest.mark.parametrize(
    ("found", "why"),
    [(hour(-1), "before the incident was detected"), (datetime.now(UTC) + timedelta(days=2), "future")],
)
def test_a_discovery_that_cannot_be(db_session, found, why):
    user, incident = _started(db_session)
    with pytest.raises(IncidentInputError, match=why):
        incident_service.record_discovery(
            db_session, incident, discovered_at=found, actor=user, reason=REASON
        )


def test_going_back_to_an_earlier_discovery_applies_at_once(db_session):
    user, incident = _started(db_session)
    incident_service.record_discovery(db_session, incident, discovered_at=hour(4), actor=user, reason=REASON)
    _agree(db_session, incident)
    assert (
        incident_service.record_discovery(db_session, incident, discovered_at=DETECTED, actor=user, reason="")
        is None
    )
    assert incident.mas_discovered_at is None
    assert _provisional(db_session, incident)[CALL] == hour(1)


def test_only_a_firm_under_mas_has_a_time_of_discovery(db_session):
    user, incident = _started(db_session, firm="sg_other")
    with pytest.raises(IncidentInputError, match="MAS"):
        incident_service.record_discovery(
            db_session, incident, discovered_at=hour(2), actor=user, reason=REASON
        )


def test_a_later_detection_time_is_held_before_the_decision_too(db_session):
    """It would give the firm more time than the strictest reading."""
    user, incident = _started(db_session)
    with pytest.raises(ApprovalReasonError):
        incident_service.update_facts(
            db_session, incident, facts=incident.facts, detected_at=hour(1), actor=user
        )
    held = incident_service.update_facts(
        db_session, incident, facts=incident.facts, detected_at=hour(1), actor=user, reason=REASON
    )
    assert held is not None and incident.detected_at == DETECTED
    _agree(db_session, incident)
    assert incident.detected_at == hour(1) and _provisional(db_session, incident)[CALL] == hour(2)


def test_an_earlier_detection_time_applies_at_once(db_session):
    user, incident = _started(db_session)
    held = incident_service.update_facts(
        db_session, incident, facts=incident.facts, detected_at=hour(-2), actor=user
    )
    assert held is None and _provisional(db_session, incident)[CALL] == hour(-1)


def test_an_eu_banks_times_can_still_be_corrected_before_the_decision(db_session):
    user, incident = _world(
        db_session, {}, detected=DETECTED, entity_type="credit_institution", regimes=["dora"]
    )
    held = incident_service.update_facts(db_session, incident, facts={}, detected_at=hour(1), actor=user)
    assert held is None and incident.detected_at == hour(1)


# --- a later day for the final report --------------------------------------------------


def test_a_later_final_report_that_mas_allowed(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    check = incident_service.put_off_final_report(
        db_session, incident, expected_on=date(2026, 11, 2), actor=user, reason="MAS agreed by email today."
    )
    assert check is not None and _due(incident)[FINAL] == hour(14 * 24)
    _agree(db_session, incident)
    assert _due(incident)[FINAL] == datetime(2026, 11, 2, 15, 59, tzinfo=UTC)


@pytest.mark.parametrize("day", [date(2026, 10, 19), date(2028, 1, 1)])
def test_a_day_that_is_no_later_or_absurd_is_refused(db_session, monkeypatch, day):
    user, incident = _confirmed(db_session, monkeypatch)
    with pytest.raises(IncidentInputError):
        incident_service.put_off_final_report(
            db_session, incident, expected_on=day, actor=user, reason="MAS agreed by email today."
        )


def test_there_is_no_later_day_before_the_decision(db_session):
    user, incident = _started(db_session)
    with pytest.raises(IncidentInputError, match="confirmed"):
        incident_service.put_off_final_report(
            db_session, incident, expected_on=date(2026, 11, 2), actor=user, reason="MAS agreed by email."
        )


# --- what is open ----------------------------------------------------------------------


def test_open_deadlines_keep_it_from_being_closed(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    with pytest.raises(incident_service.ClosureBlockedError, match="MAS phone call"):
        incident_service.close_incident(db_session, incident, actor=user, root_cause="software_fault")
    assert incident.status is not IncidentStatus.CLOSED


def test_the_first_thing_to_do_is_to_phone(db_session, monkeypatch):
    _, incident = _confirmed(db_session, monkeypatch)
    step = next_step_service.for_incident(incident, hour(2), incident.regulatory_profile)
    assert step.action.label == "Phone MAS and record the call" and step.action.section == "mas-call"
    assert step.action.tone == "urgent" and step.milestone == "MAS phone call"
    row = dashboard_service.build_row(incident, hour(2), incident.regulatory_profile)
    assert row.is_overdue


def test_before_the_decision_the_page_says_that_the_call_is_missing(db_session):
    _, incident = _started(db_session, {})
    profile = profile_service.governing(db_session, incident)
    step = next_step_service.for_incident(incident, hour(0.5), profile)
    assert step.milestone == "MAS phone call" and step.state == "provisional"
    assert "mas-call" in [gap.section for gap in step.missing]


def test_the_timeline_shows_what_they_run_from(db_session):
    user, incident = _started(db_session)
    incident_service.record_discovery(db_session, incident, discovered_at=hour(2), actor=user, reason=REASON)
    _agree(db_session, incident)
    profile = profile_service.governing(db_session, incident)
    found = clock_service.provisional_deadlines(incident, profile)
    points = timeline_service.for_incident(incident, {}, found, hour(2.5))
    assert [p.label for p in points] == [
        "Found to be serious",
        "Now",
        "MAS phone call",
        "MAS initial report",
        "MAS final report",
    ]


# --- reminders -------------------------------------------------------------------------


def test_the_hour_before_the_decision_has_its_reminders(db_session):
    _, incident = _started(db_session, {})
    (first,) = _kinds(db_session, incident, hour(0.1))
    assert "MAS phone call" in first[1] and "provisional" in first[0]
    (passed,) = _kinds(db_session, incident, hour(1.1))
    assert "MAS phone call" in passed[1] and "passed" in passed[0]
    assert "awareness time" not in first[1] + passed[1]


def test_a_confirmed_incident_has_the_usual_reminders(db_session, monkeypatch):
    _, incident = _confirmed(db_session, monkeypatch, at=0.1)
    sent = _kinds(db_session, incident, hour(0.6))
    assert any("MAS phone call" in subject + text for subject, text in sent)


# --- on the page and in the API --------------------------------------------------------


def _bank(client, firm="sg_bank", **config):
    config |= {"entity_type": firm, "member_state": "SG"}
    resp = client.patch("/api/config", json=config, headers=bearer(client, "admin"))
    assert resp.status_code == 200, resp.text


def _alert(client, reference="sg-1"):
    """An incident from an alert that says only when it was detected."""
    alert = {k: v for k, v in DEMO_WEBHOOK_PAYLOAD.items() if k not in ("facts", "awareness_at")}
    alert |= {"source_reference": reference, "detected_at": DETECTED.isoformat(), "facts": {}}
    return post_webhook(client, alert)["id"]


def _page(client, incident_id, role="compliance"):
    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})
    return client.get(f"/incidents/{incident_id}").text


def test_the_page_asks_mas_questions_with_mas_examples(app_client):
    _bank(app_client)
    incident_id = _alert(app_client)
    page = _page(app_client, incident_id)
    assert all(f'name="{name}"' in page for name in (EVENT, OPERATIONS, CUSTOMERS))
    assert "cash machine" in page and "MAS phone call" in page
    assert "uk_consumer_harm" not in page and "critical_services_affected" not in page


@pytest.mark.parametrize(
    "firm, notice",
    [
        ("sg_bank", "FSM-N05"),
        ("sg_insurer", "FSM-N03"),
        ("sg_payment_firm", "FSM-N13"),
        ("sg_capital_markets_firm", "FSM-N21"),
    ],
)
def test_each_kind_of_firm_reads_its_own_notice(app_client, firm, notice):
    """The four notices set the same limits in the same paragraphs."""
    _bank(app_client, firm)
    page = _page(app_client, _alert(app_client))
    assert f"within 1 hour of discovering it (Notice {notice}, paragraph 7)" in page
    assert "14 days from discovering it" in page and f"(Notice {notice}, paragraph 8)" in page
    assert set(re.findall(r"FSM-N\d+", page)) == {notice}


def test_a_later_discovery_from_the_page_and_the_api(app_client):
    _bank(app_client)
    first, second = _alert(app_client), _alert(app_client, "sg-2")
    assert 'action="/incidents/' + first + '/later-discovery"' in _page(app_client, first)
    resp = app_client.post(
        f"/incidents/{first}/later-discovery",
        data={"discovered_at": "2026-10-05T12:00", "time_zone": "Asia/Singapore", "reason": REASON},
    )
    assert "time of discovery" in resp.text and "second person" in resp.text
    resp = app_client.post(
        f"/api/incidents/{second}/later-discovery",
        json={"discovered_at": "2026-10-05T04:00:00Z", "reason": REASON},
        headers=bearer(app_client, "analyst"),
    )
    assert resp.status_code == 202 and resp.json()["mas_discovered_at"] is None
    (check,) = resp.json()["approvals"]
    app_client.post(
        f"/api/approvals/{check['id']}/approve",
        json={},
        headers=bearer(app_client, "compliance"),
    )
    found = app_client.get(f"/api/incidents/{second}", headers=bearer(app_client, "analyst")).json()
    assert found["mas_discovered_at"].startswith("2026-10-05T04:00")


# --- the only time a Singapore firm gives is when it was detected ---------------------


def _in_singapore(client, firm="sg_bank"):
    _bank(client, firm, default_timezone="Asia/Singapore")
    client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})


@pytest.mark.parametrize("firm", ["sg_bank", "sg_other"])
def test_a_new_incident_asks_only_when_it_was_detected(app_client, firm):
    _in_singapore(app_client, firm)
    page = app_client.get("/incidents/new").text
    assert 'name="detected_at"' in page and 'name="awareness_at"' not in page and "aware of" not in page
    assert ("MAS&#39;s deadlines run from this time" in page) == (firm == "sg_bank")
    typed = {"title": "Outage", "detected_at": "2026-10-05T10:00", "time_zone": "Asia/Singapore"}
    incident = app_client.post("/incidents/new", data=typed)
    assert incident.status_code == 200 and "2026-10-05 10:00" in incident.text
    assert "Awareness" not in incident.text and "awareness time" not in incident.text
    assert 'name="awareness_at"' not in incident.text


def test_other_firms_are_still_asked_when_they_became_aware(app_client):
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    page = app_client.get("/incidents/new").text
    assert 'name="awareness_at"' in page and "The legal deadlines run from this time" in page


@pytest.mark.parametrize(
    "claims, detected",
    [
        ({"detected_at": "2026-03-10T08:00:00Z", "awareness_at": "2026-03-10T08:15:00Z"}, "2026-03-10T08:00"),
        ({"detected_at": "2026-03-10T08:00:00Z", "awareness_at": "2026-03-10T07:45:00Z"}, "2026-03-10T07:45"),
        ({"detected_at": None, "awareness_at": None}, None),
        ({"detected_at": "2026-03-10T08:00:00Z", "awareness_at": None}, "2026-03-10T08:00"),
    ],
)
def test_an_alert_gives_the_time_of_detection(app_client, claims, detected):
    """The earliest the sender claims, and with no claim when the alert came:
    somebody has known of it since then."""
    _in_singapore(app_client)
    body = post_webhook(app_client, {**DEMO_WEBHOOK_PAYLOAD, **claims}, confirm_awareness=False)
    assert body["awareness_at"] is None
    assert body["detected_at"].startswith(detected or body["received_at"][:16])
    page = app_client.get(f"/incidents/{body['id']}").text
    assert "confirmation of the awareness time" not in page and "No awareness time yet" not in page


@pytest.mark.parametrize("firm, asked", [("sg_bank", False), ("sg_other", False), ("uk_bank", True)])
def test_the_printed_sheet_asks_for_the_same_times(firm, asked):
    sheet = pack(
        entity_type=firm, member_state={"sg": "SG", "uk": "GB"}[firm[:2]], regimes=laws.laws_of(firm)
    )
    assert "when the incident was detected" in sheet and ("when you became aware" in sheet) == asked


def test_an_awareness_time_that_is_there_can_still_be_corrected(app_client):
    """Given through the API, or from before the firm moved to Singapore."""
    _in_singapore(app_client)
    resp = app_client.post(
        "/api/incidents",
        json={
            "title": "Outage",
            "detected_at": "2026-10-05T02:00:00Z",
            "awareness_at": "2026-10-05T01:00:00Z",
        },
        headers=bearer(app_client, "compliance"),
    )
    page = app_client.get(f"/incidents/{resp.json()['id']}").text
    assert 'name="awareness_at"' in page and "<dt>Awareness</dt>" in page
