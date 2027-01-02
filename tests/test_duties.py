"""What DORA asks for besides the three reports (services/duty_service.py):
telling clients, taking back "major", updating the intermediate report after
the recovery, and saying that a report will be late."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from conftest import (
    DEMO_WEBHOOK_PAYLOAD,
    PASSWORD,
    USERS,
    approve_checks,
    bearer,
    classify_and_confirm,
    post_webhook,
    ready_to_send,
    record_sent,
    send_draft,
)
from test_phase0_baseline import MAJOR, NOT_MAJOR, _classify_and_confirm_at, _world, hour

from app.config import Settings
from app.models import CustomerConfig, Role, User
from app.models.customer_config import SINGLETON_ID
from app.schemas.facts import IncidentFacts, deciding_facts, stored_time
from app.services import (
    approval_service,
    clock_service,
    draft_service,
    duty_service,
    incident_service,
    next_step_service,
    reminder_service,
    rules_service,
)

CLIENTS = "clients_financial_interests_affected"
RECOVERED = "regular_activities_recovered_at"
TOLD = {**MAJOR, CLIENTS: False}


def _confirmed(db, monkeypatch, facts, *, at=2):
    user, incident = _world(db, facts, member_state="FI", entity_type="credit_institution", regimes=["dora"])
    _classify_and_confirm_at(db, monkeypatch, incident, user, hour(at))
    return user, incident


def _utc(moment: datetime) -> str:
    return f"{moment:%Y-%m-%d %H:%M:%S}"


def _owed(incident) -> list[str | None]:
    """Without the review after the incident, which test_post_incident_review.py covers."""
    duties = incident_service.open_duties(incident)
    return [duty.stage for duty in duties if duty.section != "post-incident"]


def _draft(db, incident, stage, user):
    config = db.get(CustomerConfig, SINGLETON_ID)
    return draft_service.generate_incident_draft(
        db, incident, config, framework="dora", stage=stage, actor=user
    )


def _send(db, incident, stage, user, at, **kwargs):
    return record_sent(db, _draft(db, incident, stage, user), user, submitted_at=at, **kwargs)


def _agree(db, incident):
    """A second person agrees with everything that waits for one."""
    other = db.query(User).filter_by(email="otto@x.io").first()
    if other is None:
        other = User(email="otto@x.io", full_name="Otto", hashed_password="x", role=Role.COMPLIANCE)
        db.add(other)
        db.commit()
    for check in approval_service.blocking(incident):
        approval_service.approve(db, check, actor=other)
    db.refresh(incident)


def _next(incident, now):
    return next_step_service.for_incident(incident, now, incident.regulatory_profile or {})


def test_the_next_deadline_says_what_it_counts_from_itself(db_session, monkeypatch):
    """A later report counts from the one before it, not from the classification."""
    user, incident = _confirmed(db_session, monkeypatch, TOLD)
    step = _next(incident, hour(3))
    assert (step.anchor_event, step.anchor_at) == ("classified_as_major", hour(2))
    _send(db_session, incident, "dora_initial", user, hour(4))
    _agree(db_session, incident)
    step = _next(incident, hour(5))
    assert step.milestone == "DORA intermediate report" and "initial notification actually sent" in step.basis
    assert (step.anchor_event, step.anchor_at) == (None, hour(4))


# --- telling clients (2022/2554 Article 19(3)) ---------------------------------------


@pytest.mark.parametrize(
    ("facts", "owed"),
    [
        ({**MAJOR, CLIENTS: True}, ["dora_clients"]),
        ({**MAJOR, CLIENTS: False}, []),
        (MAJOR, [None]),  # nobody has said: that is asked first
        ({**NOT_MAJOR, CLIENTS: True}, []),  # not a major incident
    ],
)
def test_clients_are_told_of_a_major_incident_that_affects_their_interests(
    db_session, monkeypatch, facts, owed
):
    _, incident = _confirmed(db_session, monkeypatch, facts)
    assert _owed(incident) == owed


def test_telling_the_clients_settles_it(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, {**MAJOR, CLIENTS: True})
    _send(db_session, incident, "dora_clients", user, hour(5))
    assert _owed(incident) == []
    # Someone checks that it really went out. If it did not, it is owed again.
    check = approval_service.blocking(incident)[-1]
    other = User(email="o@x.io", full_name="O", hashed_password="x", role=Role.COMPLIANCE)
    db_session.add(other)
    db_session.commit()
    approval_service.reject(db_session, check, actor=other, note="The mailing never left the queue.")
    db_session.refresh(incident)
    assert _owed(incident) == ["dora_clients"]


def test_the_answer_changes_no_classification(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, MAJOR)
    facts = {**MAJOR, CLIENTS: True, RECOVERED: "2026-03-10T12:00:00+00:00"}
    incident_service.update_facts(db_session, incident, facts=facts, actor=user)
    assert incident.review_opened_at is None
    assert deciding_facts(incident.facts) == deciding_facts(MAJOR)
    assert "re-run" not in _next(incident, hour(3)).action.label


def test_nothing_internal_is_put_into_the_text_for_clients(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, {**MAJOR, CLIENTS: True})
    incident.title, incident.description = "db-prod-7 breached", "Attacker used svc_backup on 10.0.0.7"
    db_session.commit()
    text = _draft(db_session, incident, "dora_clients", user).content
    assert "Acme" in text and "measures taken to limit the harm" in text
    for internal in ("db-prod-7", "svc_backup", incident.id, "Corvin", "DRAFT"):
        assert internal not in text


def test_a_near_deadline_comes_first_and_the_clients_next(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, {**MAJOR, CLIENTS: True})
    step = _next(incident, hour(3))
    assert step.action.label == "Draft DORA initial notification"
    assert any("Tell the clients" in gap.text for gap in step.missing)

    _send(db_session, incident, "dora_initial", user, hour(3))
    _agree(db_session, incident)
    step = _next(incident, hour(4))  # the intermediate report has 71 hours left
    assert step.action.label.startswith("Tell the clients")
    assert "Article 19(3)" in (step.why or "") and step.milestone == "DORA intermediate report"
    assert "Draft DORA intermediate" in _next(incident, hour(60)).action.label


# --- taking back "major" (2025/302 Article 5) ----------------------------------------


def _reported_then_not_major(db, monkeypatch):
    user, incident = _confirmed(db, monkeypatch, TOLD)
    _send(db, incident, "dora_initial", user, hour(3), authority_reference="FIN-77")
    _agree(db, incident)
    incident_service.update_facts(db, incident, facts={**NOT_MAJOR, CLIENTS: False}, actor=user)
    _classify_and_confirm_at(db, monkeypatch, incident, user, hour(30))
    db.refresh(incident)
    return user, incident


def test_the_authority_is_told_when_a_reported_incident_never_was_major(db_session, monkeypatch):
    user, incident = _reported_then_not_major(db_session, monkeypatch)
    # Not while the second person's check of that decision is open.
    assert "dora" in approval_service.contested_regimes(incident)
    assert _owed(incident) == []
    _agree(db_session, incident)
    assert _owed(incident) == ["dora_withdrawal"]
    assert duty_service.available_stages(incident, incident_service.latest_confirmed_run(incident)) == {
        "dora": ["dora_withdrawal"]
    }

    draft = _draft(db_session, incident, "dora_withdrawal", user)
    assert "major incident reclassified as non-major" in draft.content
    assert "FIN-77" in draft.content and _utc(hour(3)) in draft.content
    assert any("at no time met them" in gap for gap in draft.placeholders)  # the reasons are a person's

    record_sent(db_session, draft, user, submitted_at=hour(31))
    assert _owed(incident) == []


def test_nothing_is_taken_back_that_was_never_reported(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, NOT_MAJOR)
    _agree(db_session, incident)
    assert _owed(incident) == []
    with pytest.raises(draft_service.DraftNotAllowedError, match="reported as major"):
        _draft(db_session, incident, "dora_withdrawal", user)


def test_a_new_report_after_the_withdrawal_can_be_taken_back_too(db_session, monkeypatch):
    user, incident = _reported_then_not_major(db_session, monkeypatch)
    _agree(db_session, incident)
    _send(db_session, incident, "dora_withdrawal", user, hour(31))
    _agree(db_session, incident)
    incident_service.update_facts(db_session, incident, facts=TOLD, actor=user)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(40))
    _send(db_session, incident, "dora_intermediate", user, hour(41))
    _agree(db_session, incident)
    incident_service.update_facts(db_session, incident, facts={**NOT_MAJOR, CLIENTS: False}, actor=user)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(50))
    db_session.refresh(incident)
    _agree(db_session, incident)
    assert _owed(incident) == ["dora_withdrawal"]


# --- updating the intermediate report (2025/301 Article 5(1)(b)) ---------------------


def _set_recovered(db, incident, user, at):
    facts = IncidentFacts(**{**incident.facts, RECOVERED: at}).to_engine_dict()
    incident_service.update_facts(db, incident, facts=facts, actor=user)


def test_the_intermediate_report_is_updated_once_activities_are_back(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, TOLD)
    _send(db_session, incident, "dora_initial", user, hour(3))
    first = _send(db_session, incident, "dora_intermediate", user, hour(24))
    assert duty_service.NOT_RECOVERED in first.content
    assert _owed(incident) == []
    _set_recovered(db_session, incident, user, hour(48))
    assert _owed(incident) == ["dora_intermediate"]

    second = _send(db_session, incident, "dora_intermediate", user, hour(50))
    assert (
        hour(48).strftime("%Y-%m-%dT%H:%M:%S") in second.content
        and duty_service.NOT_RECOVERED not in second.content
    )
    assert _owed(incident) == []
    # The final report runs from the latest updated one (Article 5(1)(c)).
    run = incident_service.latest_confirmed_run(incident)
    final = clock_service.compute_incident_clocks(incident, run)["dora"].deadlines[2]
    assert final.starts_at == hour(50)


def test_the_first_intermediate_report_is_due_once_activities_are_back(db_session, monkeypatch):
    """DORA Article 19(4)(b): as soon as the status has changed significantly.
    The 72 hours are the latest (2025/301 Article 5(1)(b))."""
    user, incident = _confirmed(db_session, monkeypatch, TOLD)
    _send(db_session, incident, "dora_initial", user, hour(4))
    _agree(db_session, incident)
    due = incident_service.open_obligations(incident)[0].deadline.due_at
    assert _owed(incident) == []
    _set_recovered(db_session, incident, user, hour(10))
    [duty] = [d for d in incident_service.open_duties(incident) if d.section != "post-incident"]
    assert (duty.stage, duty.what) == (
        "dora_intermediate",
        "Send the intermediate report: regular activities are back",
    )
    assert "19(4)(b)" in duty.why and _next(incident, hour(11)).action.label == duty.what
    assert incident_service.open_obligations(incident)[0].deadline.due_at == due
    # Closing names the report once, not as a deadline and a duty.
    with pytest.raises(incident_service.ClosureBlockedError) as blocked:
        incident_service.close_incident(db_session, incident, actor=user, root_cause="system_failure")
    assert str(blocked.value).lower().count("intermediate report") == 1

    _send(db_session, incident, "dora_intermediate", user, hour(12))
    assert _owed(incident) == []


def test_correcting_the_initial_notification_does_not_tell_of_the_recovery(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, TOLD)
    _send(db_session, incident, "dora_initial", user, hour(4))
    _set_recovered(db_session, incident, user, hour(10))
    _send(db_session, incident, "dora_initial", user, hour(12))
    assert _owed(incident) == ["dora_intermediate"]


@pytest.mark.parametrize("initial_at", [None, 12])
def test_a_recovery_before_the_initial_notification_asks_for_nothing_more(
    db_session, monkeypatch, initial_at
):
    user, incident = _confirmed(db_session, monkeypatch, TOLD)
    _set_recovered(db_session, incident, user, hour(3))
    if initial_at is not None:
        _send(db_session, incident, "dora_initial", user, hour(initial_at))
    assert _owed(incident) == []


def test_the_page_says_when_72_hours_are_too_long(app_client):
    """It stands next to the deadline until the intermediate report is sent."""
    compliance = bearer(app_client, "compliance")
    incident_id = post_webhook(app_client)["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    _login(app_client)
    sooner = "Send the intermediate report sooner if the incident changes significantly"
    assert sooner in app_client.get(f"/incidents/{incident_id}").text
    for stage in ("dora_initial", "dora_intermediate"):
        _send_by_api(app_client, incident_id, stage, compliance)
    assert sooner not in app_client.get(f"/incidents/{incident_id}").text


def test_a_report_sent_after_the_recovery_that_did_not_mention_it_is_updated(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, TOLD)
    _send(db_session, incident, "dora_initial", user, hour(3))
    _send(db_session, incident, "dora_intermediate", user, hour(24))
    _set_recovered(db_session, incident, user, hour(20))  # found out later
    assert _owed(incident) == ["dora_intermediate"]


def test_no_update_is_owed_after_the_final_report(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, TOLD)
    for stage, at in (("dora_initial", 3), ("dora_intermediate", 24), ("dora_final", 72)):
        _send(db_session, incident, stage, user, hour(at))
    _set_recovered(db_session, incident, user, hour(48))
    assert _owed(incident) == []


def test_the_recovery_time_is_kept_in_utc_and_refused_when_it_makes_no_sense():
    def kept(value):
        return IncidentFacts(**{RECOVERED: value}).to_engine_dict().get(RECOVERED)

    assert kept("2026-03-10T14:00:00+02:00") == "2026-03-10T12:00:00+00:00"
    assert kept("2026-03-10T12:00:00Z") == kept("2026-03-10T12:00:00") == "2026-03-10T12:00:00+00:00"
    assert kept(None) is None and kept("") is None
    for wrong in ("yesterday", "0001-01-01T00:00:00Z", (datetime.now(UTC) + timedelta(days=1)).isoformat()):
        with pytest.raises(ValueError, match=RECOVERED):
            kept(wrong)
    # What an older alert may have sent under the same name breaks nothing.
    assert [stored_time(v) for v in (None, 7, "soon", "2026-03-10T12:00", [])] == [None] * 5


# --- a report that will be late (2025/301 Article 5(3)) ------------------------------


def test_a_delay_notice_names_the_report_and_its_time_limit(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, TOLD)
    draft = _draft(db_session, incident, "dora_delay", user)
    assert "- Report: Initial notification" in draft.content
    assert _utc(hour(6)) in draft.content  # 4 hours from hour 2
    assert any("why the report cannot be sent" in gap for gap in draft.placeholders)


def test_the_report_stays_due_after_a_delay_notice(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, TOLD)
    run = incident_service.latest_confirmed_run(incident)
    before = clock_service.compute_incident_clocks(incident, run)["dora"].deadlines
    _send(db_session, incident, "dora_delay", user, hour(5))
    assert clock_service.compute_incident_clocks(incident, run)["dora"].deadlines == before
    assert [o.stage for o in incident_service.open_obligations(incident)][0] == "dora_initial"
    assert duty_service.delays_told(incident) == {"Initial notification": hour(5)}
    assert "dora_delay" not in duty_service.available_stages(incident, run)["dora"]

    # Once that report is sent, a notice can be needed for the next one.
    _send(db_session, incident, "dora_initial", user, hour(9))
    assert duty_service.report_to_delay(incident, run).label == "Intermediate report"
    assert "dora_delay" in duty_service.available_stages(incident, run)["dora"]
    assert duty_service.delays_told(incident) == {"Initial notification": hour(5)}


def test_a_late_report_nobody_explained_is_pointed_out(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, TOLD)

    def told_why(now):
        return not any("why the DORA report is late" in gap.text for gap in _next(incident, now).missing)

    assert told_why(hour(5))
    assert not told_why(hour(7))
    _send(db_session, incident, "dora_delay", user, hour(5))
    assert told_why(hour(7))


def test_reminders_say_what_to_do_about_a_late_report(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, TOLD)

    def text(now):
        (due,) = [
            r
            for r in reminder_service.find_due_reminders(db_session, now=now)
            if r.framework == "dora" and r.milestone == "Initial notification"
        ]
        return reminder_service.compose(due, now=now, settings=Settings(), tz_name="UTC")[1]

    assert "tell the authority before then and say why" in text(hour(5.5))
    assert "tell it now and say why" in text(hour(7))
    _send(db_session, incident, "dora_delay", user, hour(5))
    assert f"was told on {hour(5):%Y-%m-%d %H:%M} UTC that it will be late" in text(hour(7))


# --- closing, the pages and the API --------------------------------------------------


def _reported_everything(client, **facts) -> str:
    """The demo alert under DORA only, with all three reports sent."""
    admin = bearer(client, "admin")
    config = {"member_state": "FI", "entity_type": "credit_institution", "regimes": ["dora"]}
    assert client.put("/api/config", json=config, headers=admin).status_code == 200
    payload = {**DEMO_WEBHOOK_PAYLOAD, "facts": {**DEMO_WEBHOOK_PAYLOAD["facts"], **facts}}
    incident_id = post_webhook(client, payload)["id"]
    compliance = bearer(client, "compliance")
    classify_and_confirm(client, incident_id, compliance)
    for stage in ("dora_initial", "dora_intermediate", "dora_final"):
        _send_by_api(client, incident_id, stage, compliance)
    approve_checks(client, incident_id)
    return incident_id


def _send_by_api(client, incident_id, stage, headers) -> dict:
    made = client.post(
        f"/api/incidents/{incident_id}/drafts", json={"framework": "dora", "stage": stage}, headers=headers
    )
    assert made.status_code in (200, 201), made.text
    sent = send_draft(client, incident_id, made.json()["id"], headers)
    assert sent.status_code == 200, sent.text
    return sent.json()


def _login(client, role="compliance"):
    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})


@pytest.mark.parametrize("answer", [True, None])
def test_an_incident_is_not_closed_before_its_clients_are_told(app_client, answer):
    incident_id = _reported_everything(app_client, **{CLIENTS: answer})
    headers = bearer(app_client, "compliance")
    review = f"/api/incidents/{incident_id}/post-incident-review"
    assert app_client.put(review, json={"disrupted": "no"}, headers=headers).status_code == 200
    close = f"/api/incidents/{incident_id}/close"
    refused = app_client.post(close, json={"root_cause": "software_fault"}, headers=headers)
    assert refused.status_code == 409
    detail = refused.json()["detail"]
    assert detail["open_deadlines"] == [] and len(detail["open_duties"]) == 1
    assert ("Tell the clients" if answer else "Say whether clients") in detail["message"]
    body = app_client.get(f"/api/incidents/{incident_id}", headers=headers).json()
    assert body["duties"] == detail["open_duties"]

    _login(app_client)
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "It can't be closed while this is still open" in page
    assert "No statutory deadline is open" not in page

    with_reason = {
        "root_cause": "software_fault",
        "exception": "legal_advice_not_applicable",
        "justification": "Counsel: no client bears any loss from this incident.",
    }
    closed = app_client.post(close, json=with_reason, headers=headers)
    assert closed.status_code == 200
    # A text nobody sent stays visible; a question can't be answered any more.
    listed = app_client.get("/dashboard?view=exceptions").text
    assert ("still open: Tell the clients" in listed) is (answer is True)
    assert "Say whether clients" not in listed


def test_the_page_speaks_of_clients_not_of_an_authority(app_client):
    incident_id = _reported_everything(app_client, **{CLIENTS: True})
    headers = bearer(app_client, "compliance")
    _login(app_client)
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "Draft the notice to clients" in page and "Draft the notice of a delay" not in page

    made = app_client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "dora", "stage": "dora_clients"},
        headers=headers,
    ).json()
    ready_to_send(app_client, incident_id, made["id"], headers)

    def card() -> str:
        page = app_client.get(f"/incidents/{incident_id}").text
        start = page.index(f'id="draft-{made["id"]}"')
        return page[start : page.index('<div class="card card-soft"', start)]

    assert "When it went to the clients" in card() and "authority" not in card()
    base = f"/api/incidents/{incident_id}/drafts/{made['id']}"
    sent = app_client.post(f"{base}/submitted", json={"sent_file_sha256": "a" * 64}, headers=headers)
    assert sent.json()["submission_verified"] is True  # nobody gives a reference for it
    assert "authority" not in card()
    refused = app_client.post(f"{base}/authority-answer", json={"outcome": "accepted"}, headers=headers)
    assert refused.status_code == 409


def test_the_recovery_time_is_typed_and_shown_in_the_local_zone(app_client):
    admin = bearer(app_client, "admin")
    app_client.put("/api/config", json={"default_timezone": "Europe/Helsinki"}, headers=admin)
    incident_id = post_webhook(app_client)["id"]
    _login(app_client)
    typed = {"time_zone": "Europe/Helsinki", RECOVERED: "2026-03-10T14:30", CLIENTS: "yes"}
    app_client.post(f"/incidents/{incident_id}/facts", data=typed)
    facts = app_client.get(f"/api/incidents/{incident_id}", headers=admin).json()["facts"]
    assert facts == {CLIENTS: True, RECOVERED: "2026-03-10T12:30:00+00:00"}
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "2026-03-10 14:30 EET" in page and 'value="2026-03-10T14:30"' in page

    wrong = app_client.post(
        f"/incidents/{incident_id}/facts",
        data={**typed, RECOVERED: "2999-01-01T00:00"},
        follow_redirects=False,
    )
    assert "future" in wrong.headers["location"]


def test_a_new_incident_form_keeps_the_recovery_time_someone_typed(app_client):
    _login(app_client)
    typed = {
        "title": "X",
        "time_zone": "UTC",
        RECOVERED: "2026-03-10T14:30",
        "detected_at": "2999-01-01T00:00",
    }
    page = app_client.post("/incidents/new", data=typed)
    assert page.status_code == 422 and 'value="2026-03-10T14:30"' in page.text


def test_the_rules_page_lists_what_must_be_sent_with_its_start(db_session):
    _world(db_session, MAJOR, member_state="FI", entity_type="credit_institution", regimes=["dora"])
    config = db_session.get(CustomerConfig, SINGLETON_ID)
    (dora,) = [law for law in rules_service.overview(db_session, config) if law.regime == "dora"]
    rows = [v for v in dora.versions if v.what == "Who else to tell"]
    under_dora = [r for r in duty_service.RULES if r.regime == "dora" and r.stage != duty_service.REVIEW]
    assert len(rows) == len(under_dora) == 4 and all(v.current for v in rows)
    assert {v.applies_from.isoformat() for v in rows} == {"2025-01-17", "2025-03-12"}
