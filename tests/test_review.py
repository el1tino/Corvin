"""C3: a material change to the facts reopens a confirmed decision.

What counts as material, per regime: a different result, a criterion newly
met or no longer met (a threshold crossed either way), or a change to a fact
the brief names (EU Member States affected, malicious access, GDPR high
risk). A material change re-runs the rules on the new facts, puts the
incident back to awaiting sign-off with a short review clock, and sends an
alert naming the owner. The confirmed decision keeps governing the
deadlines until a named person re-confirms or replaces it. A repeat alert's
facts are a proposal the analyst accepts or rejects; they never overwrite
the incident's facts on their own.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from conftest import (
    CONFIRM_REASON,
    DEMO_WEBHOOK_PAYLOAD,
    DORA_V2_NOT_MET,
    PASSWORD,
    USERS,
    WEBHOOK_TOKEN,
    bearer,
    classify_and_confirm,
    post_webhook,
)
from sqlalchemy import select

from app.auth.security import hash_password
from app.config import Settings
from app.models import AuditEvent, CustomerConfig, IncidentSource, IncidentStatus, Role, User
from app.models.customer_config import SINGLETON_ID
from app.services import clock_service, incident_service, reminder_service, review_service

AWARE = datetime(2026, 2, 3, 8, 0, tzinfo=UTC)
MAJOR = dict(DEMO_WEBHOOK_PAYLOAD["facts"])
NOT_MAJOR = {
    **MAJOR,
    **DORA_V2_NOT_MET,
    "critical_services_affected": False,
    "affected_clients_pct": 0,
    "affected_financial_counterparts_pct": 0,
    "downtime_minutes": 0,
    "member_states_affected_count": 1,
    "economic_impact_amount_eur": 0,
}
REASON = "The SIEM counted test accounts; the real count is unchanged."


def _world(db, facts, role=Role.COMPLIANCE):
    user = User(email="cara@x.io", full_name="Cara Lind", hashed_password=hash_password("pw"), role=role)
    db.add_all([user, CustomerConfig(id=SINGLETON_ID, entity_name="Pohjola Demo Bank")])
    db.commit()
    incident = incident_service.create_incident(
        db, title="Outage", source=IncidentSource.MANUAL, facts=facts, awareness_at=AWARE, created_by=user
    )
    return user, incident


def _confirmed(db, facts):
    user, incident = _world(db, facts)
    run = incident_service.run_classification(db, incident, user)
    incident_service.confirm_classification(db, incident, run.id, user, reason=CONFIRM_REASON)
    return user, incident, run


def _events(db, incident, event_type):
    return (
        db.execute(
            select(AuditEvent)
            .where(AuditEvent.incident_id == incident.id, AuditEvent.event_type == event_type)
            .order_by(AuditEvent.seq)
        )
        .scalars()
        .all()
    )


# --- what is material --------------------------------------------------------


def test_crossing_a_threshold_reopens_the_decision(db_session):
    user, incident, governing = _confirmed(db_session, NOT_MAJOR)
    before = datetime.now(UTC)

    # Critical services, and now two Article 9 criteria: DORA major.
    crossed = {
        **NOT_MAJOR,
        "critical_services_affected": True,
        "affected_clients_pct": 40,
        "economic_impact_amount_eur": 250000,
    }
    incident_service.update_facts(db_session, incident, facts=crossed, actor=user)

    assert incident.status is IncidentStatus.PENDING_CONFIRMATION
    assert before <= incident.review_opened_at <= datetime.now(UTC)
    assert incident.review_due_at == incident.review_opened_at + timedelta(minutes=240)
    assert any("DORA" in r and "reportable" in r for r in incident.review_reasons)
    # The rules ran again on the new facts...
    latest = incident_service.latest_classification_run(incident)
    assert latest.id != governing.id and latest.facts_snapshot == incident.facts
    assert latest.results["dora"]["result"] == "reportable" and not latest.is_confirmed
    # ...but the confirmed decision still governs.
    assert incident_service.latest_confirmed_run(incident).id == governing.id
    assert clock_service.dora_classified_as_major_at(incident) is None
    [opened] = _events(db_session, incident, "review.opened")
    assert opened.payload["reasons"] == incident.review_reasons
    assert opened.payload["governing_run_id"] == governing.id


def test_a_change_that_crosses_nothing_leaves_the_decision(db_session):
    user, incident, governing = _confirmed(db_session, NOT_MAJOR)
    runs = len(incident.classification_runs)

    # No rule reads this count, and DORA stays below every threshold.
    incident_service.update_facts(
        db_session,
        incident,
        facts={**NOT_MAJOR, "data_subjects_affected_count": 5000, "affected_clients_pct": 3},
        actor=user,
    )

    assert incident.status is IncidentStatus.CONFIRMED
    assert incident.review_opened_at is None and incident.review_due_at is None
    assert len(incident.classification_runs) == runs
    assert not _events(db_session, incident, "review.opened")


def test_a_new_member_state_is_material_even_when_the_result_holds(db_session):
    facts = {**MAJOR, "member_states_affected_count": 2}
    user, incident, _ = _confirmed(db_session, facts)

    incident_service.update_facts(
        db_session, incident, facts={**facts, "member_states_affected_count": 3}, actor=user
    )

    assert incident.review_opened_at is not None
    assert any("Member States" in r and "2" in r and "3" in r for r in incident.review_reasons)


def test_gdpr_high_risk_is_material(db_session):
    facts = {**MAJOR, "breach_likely_high_risk_to_individuals": False}
    user, incident, _ = _confirmed(db_session, facts)

    incident_service.update_facts(
        db_session, incident, facts={**facts, "breach_likely_high_risk_to_individuals": True}, actor=user
    )

    assert any(r.startswith("GDPR") for r in incident.review_reasons)


def test_a_criterion_no_longer_met_is_material(db_session):
    user, incident, _ = _confirmed(db_session, MAJOR)

    incident_service.update_facts(
        db_session, incident, facts={**MAJOR, "economic_impact_amount_eur": 10}, actor=user
    )

    assert any("no longer met" in r and "Article 9(6)" in r for r in incident.review_reasons)


def test_material_changes_ignore_regimes_that_do_not_apply():
    governing = type("Run", (), {})()
    governing.results = {"nis2": {"result": "not_applicable", "fired_rules": []}}
    governing.facts_snapshot = {"severe_operational_disruption": False}
    results = {"nis2": {"result": "not_applicable", "fired_rules": []}}
    assert review_service.material_changes(governing, results, {"severe_operational_disruption": True}) == []


# --- resolving a review ------------------------------------------------------


def test_confirming_the_new_run_replaces_the_decision_and_closes_the_review(db_session):
    user, incident, governing = _confirmed(db_session, NOT_MAJOR)
    incident_service.update_facts(db_session, incident, facts=MAJOR, actor=user)
    fresh = incident_service.latest_classification_run(incident)

    incident_service.confirm_classification(db_session, incident, fresh.id, user)

    assert incident.status is IncidentStatus.CONFIRMED
    assert (incident.review_opened_at, incident.review_due_at, incident.review_reasons) == (None, None, None)
    assert clock_service.dora_classified_as_major_at(incident) == fresh.confirmed_at
    [closed] = _events(db_session, incident, "review.closed")
    assert closed.payload == {
        "outcome": "replaced",
        "classification_run_id": fresh.id,
        "previous_run_id": governing.id,
    }
    assert "replaced" in closed.summary


def test_a_second_material_change_keeps_the_first_review_clock(db_session):
    user, incident, _ = _confirmed(db_session, NOT_MAJOR)
    incident_service.update_facts(
        db_session, incident, facts={**NOT_MAJOR, "member_states_affected_count": 2}, actor=user
    )
    due = incident.review_due_at

    incident_service.update_facts(db_session, incident, facts=MAJOR, actor=user)

    assert incident.review_due_at == due
    assert any("DORA" in r and "reportable" in r for r in incident.review_reasons)
    assert len(_events(db_session, incident, "review.opened")) == 1
    assert len(_events(db_session, incident, "review.updated")) == 1


def test_an_incident_under_review_cannot_be_closed(db_session):
    facts = {**NOT_MAJOR, "personal_data_involved": False, "severe_operational_disruption": False}
    user, incident, _ = _confirmed(db_session, facts)
    incident_service.update_facts(
        db_session, incident, facts={**facts, "personal_data_involved": True}, actor=user
    )

    with pytest.raises(incident_service.ReviewOpenError):
        incident_service.close_incident(db_session, incident, actor=user)
    assert incident.status is not IncidentStatus.CLOSED


def test_edits_before_the_first_confirmation_open_no_review(db_session):
    user, incident = _world(db_session, NOT_MAJOR)
    incident_service.run_classification(db_session, incident, user)

    incident_service.update_facts(db_session, incident, facts=MAJOR, actor=user)

    assert incident.review_opened_at is None
    assert incident.status is IncidentStatus.PENDING_CONFIRMATION


# --- repeat alerts propose facts ---------------------------------------------


def _webhook(client, facts):
    return client.post(
        "/webhook/incidents",
        json={**DEMO_WEBHOOK_PAYLOAD, "facts": facts},
        headers={"X-Webhook-Token": WEBHOOK_TOKEN},
    )


def _confirmed_alert(client, facts) -> str:
    incident_id = post_webhook(client, {**DEMO_WEBHOOK_PAYLOAD, "facts": facts})["id"]
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    return incident_id


def _get(client, incident_id) -> dict:
    return client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "compliance")).json()


def test_a_material_repeat_alert_proposes_its_facts(app_client):
    incident_id = _confirmed_alert(app_client, NOT_MAJOR)

    resp = _webhook(app_client, MAJOR)

    assert resp.status_code == 200
    body = resp.json()
    assert body["repeat_delivery"] and body["status"] == IncidentStatus.PENDING_CONFIRMATION.value
    assert body["facts"] == NOT_MAJOR, "a repeat alert never overwrites the facts"
    changed = {k: v for k, v in MAJOR.items() if NOT_MAJOR.get(k) != v}
    assert body["fact_proposal"]["facts"] == changed
    assert body["fact_proposal"]["source"] == "webhook:phishing-scanner"
    assert body["review"]["due_at"] and body["review"]["reasons"]
    latest = body["latest_classification"]
    assert latest["facts_snapshot"] == MAJOR and latest["results"]["dora"]["result"] == "reportable"
    # Nothing can be confirmed until the proposal is accepted or rejected.
    resp = app_client.post(
        f"/api/incidents/{incident_id}/classify/confirm",
        json={"classification_run_id": latest["id"]},
        headers=bearer(app_client, "analyst"),
    )
    assert resp.status_code == 409 and "repeat alert" in resp.json()["detail"]


def test_accepting_a_proposal_makes_it_a_new_fact_version(app_client):
    incident_id = _confirmed_alert(app_client, NOT_MAJOR)
    _webhook(app_client, MAJOR)
    analyst = bearer(app_client, "analyst")

    resp = app_client.post(f"/api/incidents/{incident_id}/proposal/accept", headers=analyst)

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["facts"] == MAJOR and body["fact_proposal"] is None
    assert body["review"]["due_at"], "the review stays open until someone confirms"
    run_id = body["latest_classification"]["id"]
    confirmed = app_client.post(
        f"/api/incidents/{incident_id}/classify/confirm",
        json={"classification_run_id": run_id},
        headers=analyst,
    )
    assert confirmed.status_code == 200, confirmed.text
    after = _get(app_client, incident_id)
    assert after["status"] == "confirmed" and after["review"] is None
    trail = app_client.get(f"/api/incidents/{incident_id}/audit", headers=bearer(app_client, "compliance"))
    types = [e["event_type"] for e in trail.json()["events"]]
    assert types.index("incident.fact_proposal_accepted") < types.index("review.closed")


def test_rejecting_a_proposal_needs_a_reason_and_leads_to_reconfirmation(app_client):
    incident_id = _confirmed_alert(app_client, NOT_MAJOR)
    _webhook(app_client, MAJOR)
    analyst = bearer(app_client, "analyst")

    short = app_client.post(
        f"/api/incidents/{incident_id}/proposal/reject", json={"reason": "no"}, headers=analyst
    )
    assert short.status_code == 422

    resp = app_client.post(
        f"/api/incidents/{incident_id}/proposal/reject", json={"reason": REASON}, headers=analyst
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["facts"] == NOT_MAJOR and body["fact_proposal"] is None
    fresh = body["latest_classification"]
    assert fresh["facts_snapshot"] == NOT_MAJOR and not fresh["is_confirmed"]
    app_client.post(
        f"/api/incidents/{incident_id}/classify/confirm",
        json={"classification_run_id": fresh["id"]},
        headers=analyst,
    )
    trail = app_client.get(f"/api/incidents/{incident_id}/audit", headers=bearer(app_client, "compliance"))
    events = trail.json()["events"]
    rejected = next(e for e in events if e["event_type"] == "incident.fact_proposal_rejected")
    assert REASON in rejected["summary"]
    closed = next(e for e in events if e["event_type"] == "review.closed")
    assert closed["payload"]["outcome"] == "re-confirmed"


def test_a_repeat_alert_before_confirmation_only_logs(app_client):
    incident_id = post_webhook(app_client, {**DEMO_WEBHOOK_PAYLOAD, "facts": NOT_MAJOR})["id"]

    body = _webhook(app_client, MAJOR).json()

    assert body["id"] == incident_id and body["fact_proposal"] is None and body["review"] is None


def test_repeat_alerts_add_to_one_proposal(app_client):
    incident_id = _confirmed_alert(app_client, NOT_MAJOR)
    _webhook(
        app_client, {**NOT_MAJOR, "critical_services_affected": True, "malicious_unauthorised_access": True}
    )
    _webhook(app_client, {**NOT_MAJOR, "member_states_affected_count": 4})

    proposal = _get(app_client, incident_id)["fact_proposal"]["facts"]
    # The second alert repeats the first's other facts as they were, which
    # withdraws them from the proposal; its own change is added.
    assert proposal == {"member_states_affected_count": 4}


def test_no_proposal_to_decide(app_client):
    incident_id = _confirmed_alert(app_client, NOT_MAJOR)
    resp = app_client.post(
        f"/api/incidents/{incident_id}/proposal/accept", headers=bearer(app_client, "analyst")
    )
    assert resp.status_code == 409


# --- reminders ---------------------------------------------------------------


class _Recorder:
    name = "rec"

    def __init__(self):
        self.messages: list[tuple[str, str]] = []

    def send(self, subject, text):
        self.messages.append((subject, text))


def test_a_review_alerts_the_owner_at_once_and_again_when_overdue(db_session):
    user, incident, _ = _confirmed(db_session, NOT_MAJOR)
    incident_service.update_facts(db_session, incident, facts=MAJOR, actor=user)
    settings = Settings(_env_file=None, reminder_webhook_url="https://chat.example/hook")
    recorder = _Recorder()

    # Straight away, whatever the time, and only once.
    now = incident.review_opened_at + timedelta(minutes=1)
    reminder_service.send_due_reminders(db_session, [recorder], now=now, settings=settings)
    reminder_service.send_due_reminders(db_session, [recorder], now=now, settings=settings)
    opened = [m for m in recorder.messages if "needs review" in m[0]]
    assert len(opened) == 1
    subject, text = opened[0]
    assert "Cara Lind" in text, "names the owner of the decision"
    assert "DORA" in text and "Outage" not in text and "Outage" not in subject
    assert "still governs" in text

    later = incident.review_due_at + timedelta(minutes=1)
    reminder_service.send_due_reminders(db_session, [recorder], now=later, settings=settings)
    overdue = [m for m in recorder.messages if "review overdue" in m[0]]
    assert len(overdue) == 1


def test_deadline_reminders_of_the_governing_decision_keep_running(db_session):
    user, incident, _ = _confirmed(db_session, NOT_MAJOR)  # GDPR reportable: 72h from awareness
    incident_service.update_facts(db_session, incident, facts=MAJOR, actor=user)

    due = reminder_service.find_due_reminders(db_session, AWARE + timedelta(hours=71), timedelta(hours=2))

    kinds = {(r.framework, r.kind) for r in due}
    assert ("gdpr", reminder_service.DUE_SOON) in kinds
    assert ("review", reminder_service.REVIEW_OPENED) in kinds


def test_a_closed_review_sends_nothing_more(db_session):
    user, incident, _ = _confirmed(db_session, NOT_MAJOR)
    incident_service.update_facts(db_session, incident, facts=MAJOR, actor=user)
    incident_service.confirm_classification(
        db_session, incident, incident_service.latest_classification_run(incident).id, user
    )
    due = reminder_service.find_due_reminders(db_session, datetime.now(UTC) + timedelta(days=1), timedelta(0))
    assert not [r for r in due if r.framework == "review"]


# --- the pages ---------------------------------------------------------------


def _login(client, role):
    client.cookies.clear()
    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})


def test_the_incident_page_shows_the_review_and_the_proposal(app_client):
    incident_id = _confirmed_alert(app_client, NOT_MAJOR)
    _webhook(app_client, MAJOR)
    _login(app_client, "analyst")

    page = app_client.get(f"/incidents/{incident_id}").text

    assert '<h3 id="review-heading">Classification under review</h3>' in page
    assert "Owner of the decision: Cara Compliance." in page
    assert "<h4>Facts from a repeat alert</h4>" in page
    assert f'action="/incidents/{incident_id}/proposal/accept"' in page
    assert f'action="/incidents/{incident_id}/proposal/reject"' in page
    assert "Facts have changed since this run" not in page
    assert "Close incident</button>" not in page

    resp = app_client.post(
        f"/incidents/{incident_id}/proposal/reject", data={"reason": "x"}, follow_redirects=False
    )
    assert resp.status_code == 303 and "err=" in resp.headers["location"]
    resp = app_client.post(f"/incidents/{incident_id}/proposal/accept", follow_redirects=False)
    assert resp.status_code == 303 and "msg=" in resp.headers["location"]
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "<h4>Facts from a repeat alert</h4>" not in page and 'id="review-heading"' in page


def test_the_dashboard_says_what_to_do(app_client):
    incident_id = _confirmed_alert(app_client, NOT_MAJOR)
    _webhook(app_client, MAJOR)
    _login(app_client, "analyst")

    page = app_client.get("/dashboard?view=signoff").text

    assert f"/incidents/{incident_id}" in page
    assert "Review facts from a repeat alert" in page


def test_the_dashboard_rejects_a_short_reason_without_changing_anything(app_client):
    incident_id = _confirmed_alert(app_client, NOT_MAJOR)
    _webhook(app_client, MAJOR)
    _login(app_client, "compliance")
    app_client.post(f"/incidents/{incident_id}/proposal/reject", data={"reason": "too short"})
    assert _get(app_client, incident_id)["fact_proposal"] is not None
    resp = app_client.post(
        f"/incidents/{incident_id}/proposal/reject", data={"reason": REASON}, follow_redirects=False
    )
    assert "msg=" in resp.headers["location"]
    assert _get(app_client, incident_id)["fact_proposal"] is None
