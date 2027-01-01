"""The phone call to MAS within the hour: what to say, recording it before
anyone has decided or approved anything, and the second person's check
afterwards (Notice FSM-N05, paragraph 7; circular MAS/TCRS/2025/08,
paragraphs 4 to 6).
"""

from datetime import UTC, datetime, timedelta

import pytest
from conftest import PASSWORD, USERS, approve_checks, bearer, post_webhook
from test_duties import _agree
from test_erasure import _erase, _everything_stored, _verify
from test_phase0_baseline import _classify_and_confirm_at
from test_sg_deadlines import (
    CALL,
    CUSTOMERS,
    DETECTED,
    FINAL,
    INITIAL,
    MINOR,
    OUTAGE,
    _alert,
    _bank,
    _due,
    _kinds,
    _page,
    _provisional,
    _started,
    hour,
)

from app.models import AuditEvent, CustomerConfig, Role, User
from app.models.customer_config import SINGLETON_ID
from app.services import (
    approval_service,
    clock_service,
    draft_service,
    incident_service,
    mas_call_service,
    next_step_service,
    profile_service,
    timeline_service,
)
from app.services.draft_service import AlreadySubmittedError, DraftNotAllowedError
from app.services.permissions import PermissionDenied

pytestmark = pytest.mark.usefixtures("singapore")

TIM = {"caller": "Cara Tan, Head of Compliance", "answered_by": "Duty Officer Lim"}


def _call(db, incident, user, at=0.5, **changes):
    return mas_call_service.record(db, incident, called_at=hour(at), actor=user, **{**TIM, **changes})


def _reject(db, incident):
    other = User(email="rita@x.io", full_name="Rita", hashed_password="x", role=Role.COMPLIANCE)
    db.add(other)
    db.commit()
    (check,) = approval_service.blocking(incident)
    approval_service.reject(db, check, actor=other, note="The duty officer has no record of this call.")
    db.refresh(incident)


# --- recording it ----------------------------------------------------------------------


def test_it_is_recorded_before_any_decision_and_checked_afterwards(db_session):
    """Decided by the owner on 1 January 2027: the call waits for nobody."""
    user, incident = _started(db_session, {})
    call = _call(db_session, incident, user)
    assert call.submitted_at == hour(0.5) and call.framework == "mas_incident"
    (check,) = approval_service.blocking(incident)
    # Who answered is someone outside the firm, and a check outlives an erasure.
    assert "MAS phone call" in check.summary and "Lim" not in check.summary + str(check.payload)
    assert "Duty Officer Lim" in call.content
    # Until the check it stays open, like every recorded report.
    assert ("mas_incident", CALL) in clock_service.unchecked_milestones(incident)
    assert CALL in _provisional(db_session, incident)

    _agree(db_session, incident)
    assert list(_provisional(db_session, incident)) == [INITIAL, FINAL]


def test_the_record_says_who_called_whom_and_what_was_known(db_session):
    user, incident = _started(db_session, {CUSTOMERS: True})
    call = _call(db_session, incident, user, note="Send the initial report by 6pm today.")
    for said in (
        "Cara Tan, Head of Compliance",
        "Duty Officer Lim",
        "Send the initial report by 6pm",
        "Outage",
    ):
        assert said in call.content
    assert "[PLACEHOLDER" not in call.content
    event = db_session.query(AuditEvent).filter_by(event_type="draft.submitted").one()
    assert event.payload["stage"] == "mas_call" and event.payload["submitted_at"] == hour(0.5).isoformat()


def test_the_call_stays_met_after_the_decision(db_session, monkeypatch):
    user, incident = _started(db_session)
    _call(db_session, incident, user)
    _agree(db_session, incident)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(2))
    assert clock_service.met_milestones(incident) == {("mas_incident", CALL)}
    nearest = clock_service.nearest_deadline(
        incident,
        clock_service.compute_incident_clocks(incident, incident_service.latest_confirmed_run(incident)),
    )
    assert nearest.stage == "mas_initial"


def test_it_moves_no_other_deadline(db_session, monkeypatch):
    user, incident = _started(db_session)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(2))
    before = _due(incident)
    _call(db_session, incident, user, at=3)
    _agree(db_session, incident)
    assert _due(incident) == before


def test_a_call_the_second_person_disputes_opens_it_again(db_session):
    user, incident = _started(db_session, {})
    _call(db_session, incident, user)
    _reject(db_session, incident)
    assert CALL in _provisional(db_session, incident)
    assert ("mas_incident", CALL) not in clock_service.unchecked_milestones(incident)
    assert _call(db_session, incident, user, at=0.9).version == 2


def test_it_is_recorded_once(db_session):
    user, incident = _started(db_session, {})
    _call(db_session, incident, user)
    with pytest.raises(AlreadySubmittedError):
        _call(db_session, incident, user)
    assert len(incident.drafts) == 1


@pytest.mark.parametrize(
    ("changes", "why"),
    [
        ({"caller": " "}, "who called"),
        ({"answered_by": ""}, "who answered"),
        ({"caller": "x" * 201}, "200 characters"),
        ({"note": "x" * 5001}, "5,000 characters"),
        ({"at": -1}, "before the incident was detected"),
    ],
)
def test_what_is_missing_or_cannot_be(db_session, changes, why):
    user, incident = _started(db_session, {})
    with pytest.raises(DraftNotAllowedError, match=why):
        _call(db_session, incident, user, **changes)
    assert not incident.drafts


def test_a_call_still_to_come_is_refused(db_session):
    user, incident = _started(db_session, {})
    with pytest.raises(DraftNotAllowedError, match="future"):
        mas_call_service.record(
            db_session, incident, called_at=datetime.now(UTC) + timedelta(hours=2), actor=user, **TIM
        )


def test_an_analyst_may_not_record_it(db_session):
    _, incident = _started(db_session, {})
    analyst = User(email="ann@x.io", full_name="Ann", hashed_password="x", role=Role.ANALYST)
    db_session.add(analyst)
    db_session.commit()
    with pytest.raises(PermissionDenied):
        _call(db_session, incident, analyst)


def test_a_firm_mas_does_not_regulate_has_no_call(db_session):
    user, incident = _started(db_session, {}, firm="sg_other")
    with pytest.raises(DraftNotAllowedError, match="MAS"):
        _call(db_session, incident, user)


def test_a_call_is_no_text_to_correct_answer_or_export(db_session, monkeypatch):
    user, incident = _started(db_session)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(0.2))
    call = _call(db_session, incident, user)
    for refused in (
        lambda: draft_service.start_correction(db_session, call, actor=user),
        lambda: draft_service.record_authority_answer(db_session, call, outcome="accepted", actor=user),
        lambda: draft_service.export_draft(db_session, call, incident, fmt="pdf", actor=user),
    ):
        with pytest.raises(DraftNotAllowedError, match="phone call"):
            refused()


def test_nobody_drafts_a_call(db_session, monkeypatch):
    user, incident = _started(db_session)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(2))
    config = db_session.get(CustomerConfig, SINGLETON_ID)
    with pytest.raises(DraftNotAllowedError, match="phone call"):
        draft_service.generate_incident_draft(
            db_session, incident, config, framework="mas_incident", stage="mas_call", actor=user
        )


# --- what to say, and whom to call -----------------------------------------------------


def _sheet(db, incident, now):
    config = db.get(CustomerConfig, SINGLETON_ID)
    return mas_call_service.sheet(incident, config, now=now)


@pytest.mark.parametrize(
    ("moment", "office_hours"),
    [
        (datetime(2026, 10, 5, 0, 29, tzinfo=UTC), False),  # Monday 8:29
        (datetime(2026, 10, 5, 0, 30, tzinfo=UTC), True),  # 8:30
        (datetime(2026, 10, 5, 9, 59, tzinfo=UTC), True),  # 17:59
        (datetime(2026, 10, 5, 10, 0, tzinfo=UTC), False),  # 18:00
        (datetime(2026, 10, 10, 3, 0, tzinfo=UTC), False),  # Saturday
        (datetime(2026, 12, 25, 3, 0, tzinfo=UTC), False),  # Christmas Day, a Friday
        (datetime(2026, 2, 17, 3, 0, tzinfo=UTC), False),  # Chinese New Year, a Tuesday
    ],
)
def test_whom_to_call_follows_mas_office_hours(db_session, moment, office_hours):
    """Circular paragraph 5 and its footnote 1."""
    _, incident = _started(db_session, {}, sg_review_officer="Mei Ling, +65 6000 0000")
    sheet = _sheet(db_session, incident, moment)
    assert sheet.office_hours is office_hours
    assert sheet.review_officer == "Mei Ling, +65 6000 0000"
    assert sheet.duty_line == "6229 9526 or 6229 9527"


def test_the_sheet_fills_in_what_corvin_knows(db_session):
    """Circular paragraph 6."""
    _, incident = _started(
        db_session,
        dict(OUTAGE),
        dora_contact_name="Cara Tan",
        uk_contact_role="Head of Compliance",
        uk_contact_department="Compliance",
        dora_contact_phone="+65 6111 1111",
    )
    sheet = _sheet(db_session, incident, DETECTED)
    said = {line.label: line.value for line in sheet.lines}
    assert said["Firm"] == "Acme"
    assert said["Who is calling"] == "Cara Tan, Head of Compliance, Compliance, +65 6111 1111"
    assert "Outage" in said["What happened"]
    assert said["When"] == "5 October 2026, 10:00 in Singapore"
    assert said["Where"] is None  # Corvin does not know it
    assert said["Impact on services and customers"] == (
        "No severe and widespread impact on operations; service to customers is materially affected"
    )


def test_what_is_not_known_is_left_to_say(db_session):
    _, incident = _started(db_session, {})
    said = {line.label: line.value for line in _sheet(db_session, incident, DETECTED).lines}
    assert said["Who is calling"] is None and said["Impact on services and customers"] is None


# --- what the page, the timeline and the reminders say ---------------------------------


def test_the_call_comes_before_confirming_what_looks_reportable(db_session):
    user, incident = _started(db_session)
    incident_service.run_classification(db_session, incident, user)
    profile = profile_service.governing(db_session, incident)

    def action(at):
        return next_step_service.for_incident(incident, hour(at), profile).action

    assert action(0.4).label == "Phone MAS and record the call" and action(0.4).section == "mas-call"
    assert action(0.4).tone == "action" and action(1.5).tone == "urgent"
    _call(db_session, incident, user)
    assert action(0.6).label == "Confirm classification"  # also before the second person's check


def test_what_does_not_look_reportable_is_decided_first(db_session):
    user, incident = _started(db_session, MINOR)
    incident_service.run_classification(db_session, incident, user)
    profile = profile_service.governing(db_session, incident)
    step = next_step_service.for_incident(incident, hour(0.4), profile)
    assert step.action.label == "Confirm classification"


def test_the_gap_goes_once_it_is_recorded(db_session):
    user, incident = _started(db_session, {})
    _call(db_session, incident, user)
    profile = profile_service.governing(db_session, incident)
    step = next_step_service.for_incident(incident, hour(0.6), profile)
    assert "mas-call" not in [gap.section for gap in step.missing]


def test_the_timeline_keeps_the_call_before_the_decision(db_session):
    user, incident = _started(db_session, {})
    _call(db_session, incident, user)
    _agree(db_session, incident)
    found = clock_service.provisional_deadlines(incident, profile_service.governing(db_session, incident))
    points = timeline_service.for_incident(incident, {}, found, hour(0.8))
    assert [(p.label, p.state) for p in points][:3] == [
        ("Detected", "happened"),
        ("MAS phone call", "sent"),
        ("Now", "now"),
    ]


def test_the_reminder_says_that_the_call_waits_for_nobody(db_session):
    _, incident = _started(db_session, {})
    ((_, text),) = _kinds(db_session, incident, hour(0.2))
    assert "needs no confirmed classification" in text


def test_an_unchecked_call_is_not_reminded_of_as_missing(db_session):
    user, incident = _started(db_session, {})
    _call(db_session, incident, user)
    sent = _kinds(db_session, incident, hour(1.2))
    assert not any("phone call" in subject and "passed" in subject for subject, _ in sent)
    ((_, signoff),) = [(s, t) for s, t in sent if "provisional deadline" in s]
    assert "recorded by Cara" in signoff and "a second person has not checked" in signoff


def test_a_call_about_what_was_less_serious_owes_no_report(db_session, monkeypatch):
    user, incident = _started(db_session, MINOR)
    _call(db_session, incident, user)
    _agree(db_session, incident)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(3))
    _agree(db_session, incident)
    assert _due(incident) == {} and _provisional(db_session, incident) == {}
    assert incident_service.open_obligations(incident) == []
    assert mas_call_service.not_serious_after_all(incident)


def test_the_page_from_the_sheet_to_the_record(app_client):
    _bank(app_client)
    incident_id = _alert(app_client)
    page = _page(app_client, incident_id)
    assert "6229 9526" in page and 'id="mas-call"' in page
    form = {
        "called_at": "2026-10-05T10:30",
        "time_zone": "Asia/Singapore",
        "caller": "Cara",
        "answered_by": "Duty Officer Lim",
    }
    resp = app_client.post(f"/incidents/{incident_id}/mas-call", data=form)
    assert resp.status_code == 200 and "second person" in resp.text
    assert "Duty Officer Lim" in resp.text and f'action="/incidents/{incident_id}/mas-call"' not in resp.text
    # A double click or a retry records nothing more.
    assert "already" in app_client.post(f"/incidents/{incident_id}/mas-call", data=form).text
    resp = app_client.get(f"/api/incidents/{incident_id}", headers=bearer(app_client, "compliance"))
    (call,) = resp.json()["drafts"]
    assert call["stage"] == "mas_call" and call["submitted_at"].startswith("2026-10-05T02:30")


def test_the_form_keeps_what_is_wrong_to_itself(app_client):
    _bank(app_client)
    incident_id = _alert(app_client)
    _page(app_client, incident_id)
    resp = app_client.post(
        f"/incidents/{incident_id}/mas-call",
        data={
            "called_at": "2026-10-05T10:30",
            "time_zone": "Asia/Singapore",
            "caller": "",
            "answered_by": "x",
        },
    )
    assert "Nothing recorded" in resp.text and "who called" in resp.text


def test_recording_it_through_the_api(app_client):
    _bank(app_client)
    incident_id = _alert(app_client)
    body = {"called_at": "2026-10-05T02:30:00Z", **TIM}
    url = f"/api/incidents/{incident_id}/mas-call"
    assert app_client.post(url, json=body, headers=bearer(app_client, "analyst")).status_code == 403
    resp = app_client.post(url, json=body, headers=bearer(app_client, "compliance"))
    assert resp.status_code == 201 and resp.json()["drafts"][0]["stage"] == "mas_call"
    assert app_client.post(url, json=body, headers=bearer(app_client, "compliance")).status_code == 409


def test_who_answered_goes_when_the_incident_is_erased(app_client):
    """An outsider's name. That MAS was phoned, when and by which user stays."""
    _bank(app_client)
    incident_id = _alert(app_client)
    compliance = bearer(app_client, "compliance")
    made = app_client.post(
        f"/api/incidents/{incident_id}/mas-call",
        json={"called_at": "2026-10-05T02:30:00Z", **TIM},
        headers=compliance,
    )
    approve_checks(app_client, incident_id)
    assert "Lim" in _everything_stored()
    closed = app_client.post(
        f"/api/incidents/{incident_id}/close", json={"root_cause": "software_fault"}, headers=compliance
    )
    assert made.status_code == 201 and closed.status_code == 200, closed.text
    _erase(app_client, incident_id)
    assert "Lim" not in _everything_stored()
    (call,) = app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()["drafts"]
    assert call["submitted_at"].startswith("2026-10-05T02:30")
    assert _verify(app_client)["ok"]


def test_an_eu_bank_sees_nothing_of_it(app_client):
    incident_id = post_webhook(app_client)["id"]
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "mas-call" not in page and "6229" not in page
