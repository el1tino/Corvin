"""Service-layer behaviour that needs a database: submitted drafts anchoring
DORA's follow-up clocks, and closing an incident."""

import re
from datetime import UTC, datetime, timedelta

from conftest import DORA_V2_NOT_MET, record_sent

from app.auth.security import hash_password
from app.models import CustomerConfig, IncidentSource, IncidentStatus, Role, User
from app.models.customer_config import SINGLETON_ID
from app.services import clock_service, draft_service, incident_service

# Two Article 9 thresholds (clients > 10%, critical-function downtime > 2h)
# with critical services affected: a DORA major incident under ruleset v2.
DORA_FACTS = {
    **DORA_V2_NOT_MET,
    "downtime_affects_critical_functions": True,
    "affected_clients_pct": 20,
    "critical_services_affected": True,
    "downtime_minutes": 300,
    "member_states_affected_count": 1,
    "data_loss_confidentiality": False,
    "data_loss_integrity": False,
    "data_loss_availability": False,
    "data_loss_authenticity": False,
    "economic_impact_amount_eur": 1000,
    "severe_operational_disruption": False,
    "significant_financial_loss": False,
    "affects_other_persons_considerable_damage": False,
    "personal_data_involved": False,
    "breach_likely_risk_to_individuals": False,
}


def _setup(db):
    user = User(email="c@x.io", full_name="Cara", hashed_password=hash_password("pw"), role=Role.COMPLIANCE)
    config = db.get(CustomerConfig, SINGLETON_ID) or CustomerConfig(id=SINGLETON_ID, entity_name="Acme")
    db.add_all([user, config])
    db.commit()
    incident = incident_service.create_incident(
        db,
        title="Outage",
        source=IncidentSource.MANUAL,
        facts=DORA_FACTS,
        awareness_at=datetime(2026, 2, 1, 8, 0, tzinfo=UTC),
        created_by=user,
    )
    run = incident_service.run_classification(db, incident, user)
    incident_service.confirm_classification(db, incident, run.id, user)
    return user, config, incident, run


def test_recording_submission_replaces_provisional_dora_clock(db_session):
    user, config, incident, run = _setup(db_session)

    before = clock_service.compute_incident_clocks(incident, run)["dora"]
    intermediate_before = next(d for d in before.deadlines if d.label == "Intermediate report")
    assert intermediate_before.provisional

    draft = draft_service.generate_incident_draft(
        db_session, incident, config, framework="dora", stage="dora_initial", actor=user
    )
    sent_at = datetime(2026, 2, 1, 11, 30, tzinfo=UTC)
    record_sent(db_session, draft, user, submitted_at=sent_at)
    db_session.refresh(incident)

    after = clock_service.compute_incident_clocks(incident, run)["dora"]
    intermediate_after = next(d for d in after.deadlines if d.label == "Intermediate report")
    assert not intermediate_after.provisional
    assert intermediate_after.due_at == sent_at + timedelta(hours=72)
    assert draft.submitted_at == sent_at


def test_submission_cannot_be_recorded_twice(db_session):
    user, config, incident, run = _setup(db_session)
    draft = draft_service.generate_incident_draft(
        db_session, incident, config, framework="dora", stage="dora_initial", actor=user
    )
    record_sent(db_session, draft, user)
    try:
        record_sent(db_session, draft, user)
    except draft_service.DraftNotAllowedError:
        pass
    else:
        raise AssertionError("second submission should be refused")


def test_confirmation_records_who_confirmed_on_the_incident(db_session):
    user, _, incident, _ = _setup(db_session)
    assert incident.confirmed_by_id == user.id
    assert incident.classification_confirmed_at is not None


def test_close_incident_is_audited_and_idempotent(db_session):
    user, _, incident, _ = _setup(db_session)
    # DORA deadlines are open, so it closes only with an exception (C4).
    incident_service.close_incident(
        db_session,
        incident,
        actor=user,
        root_cause="software_fault",
        reason="resolved",
        exception="tracked_on_another_incident",
        justification="Reported under the parent incident for the same outage.",
    )
    incident_service.close_incident(db_session, incident, actor=user)
    assert incident.status is IncidentStatus.CLOSED

    from app.audit.service import list_events_for_incident

    closes = [
        e for e in list_events_for_incident(db_session, incident.id) if e.event_type == "incident.closed"
    ]
    assert len(closes) == 1
    assert "resolved" in closes[0].summary


def test_classifying_more_than_24h_after_awareness_gives_four_hours_not_a_passed_deadline(db_session):
    """2025/301 Article 5(2), end to end: aware two days ago, classified as
    major now, so the initial notification is due 4 hours from now."""
    user = User(email="c@x.io", full_name="Cara", hashed_password=hash_password("pw"), role=Role.COMPLIANCE)
    db_session.add_all([user, CustomerConfig(id=SINGLETON_ID, entity_name="Acme")])
    db_session.commit()
    incident = incident_service.create_incident(
        db_session,
        title="Found late",
        source=IncidentSource.MANUAL,
        facts=DORA_FACTS,
        awareness_at=datetime.now(UTC) - timedelta(days=2),
        created_by=user,
    )
    run = incident_service.run_classification(db_session, incident, user)
    incident_service.confirm_classification(db_session, incident, run.id, user)

    clock = clock_service.compute_incident_clocks(incident, run)["dora"]
    initial = next(d for d in clock.deadlines if d.label == "Initial notification")
    assert initial.due_at == incident.classification_confirmed_at + timedelta(hours=4)
    assert initial.due_at > datetime.now(UTC)
    assert clock.classified_after_24h


def _submit(db, incident, run, config, user, stage, at):
    framework = stage.split("_")[0]
    draft = draft_service.generate_incident_draft(
        db, incident, config, framework=framework, stage=stage, actor=user
    )
    record_sent(db, draft, user, submitted_at=at)
    db.refresh(incident)
    return draft


def test_dora_final_report_runs_from_the_latest_intermediate_report(db_session):
    """2025/301 Article 5(1)(c): one month after the intermediate report or,
    where applicable, the latest updated intermediate report."""
    user, config, incident, run = _setup(db_session)
    _submit(db_session, incident, run, config, user, "dora_initial", datetime(2026, 2, 1, 10, 0, tzinfo=UTC))
    _submit(
        db_session, incident, run, config, user, "dora_intermediate", datetime(2026, 2, 3, 9, 0, tzinfo=UTC)
    )
    updated = datetime(2026, 2, 10, 16, 0, tzinfo=UTC)
    _submit(db_session, incident, run, config, user, "dora_intermediate", updated)

    final = next(
        d
        for d in clock_service.compute_incident_clocks(incident, run)["dora"].deadlines
        if d.label == "Final report"
    )
    assert not final.provisional
    assert final.due_at == datetime(2026, 3, 10, 16, 0, tzinfo=UTC)


NIS2_FACTS = {**DORA_FACTS, "severe_operational_disruption": True}


def test_nis2_final_report_clock_follows_the_submitted_notification(db_session):
    user, config, incident, run = _setup(db_session)
    incident_service.update_facts(db_session, incident, facts=NIS2_FACTS, actor=user)
    run = incident_service.run_classification(db_session, incident, user)
    incident_service.confirm_classification(db_session, incident, run.id, user)
    assert run.results["nis2"]["result"] == "reportable"

    def final():
        clock = clock_service.compute_incident_clocks(incident, run)["nis2"]
        return next(d for d in clock.deadlines if d.label == "Final report")

    assert final().provisional  # aware 2026-02-01 08:00, nothing submitted yet
    assert final().due_at == datetime(2026, 3, 4, 8, 0, tzinfo=UTC)

    notified = datetime(2026, 2, 3, 17, 45, tzinfo=UTC)
    _submit(db_session, incident, run, config, user, "nis2_notification", notified)
    assert not final().provisional
    assert final().due_at == datetime(2026, 3, 3, 17, 45, tzinfo=UTC)


def test_draft_timestamps_are_readable_utc_not_raw_iso(db_session):
    """Field lines give times as `2026-02-01 08:00:00` under a `(UTC)` label,
    not raw ISO with a `T`, an offset and microseconds. Not so the official form."""
    user, config, incident, run = _setup(db_session)
    draft = draft_service.generate_incident_draft(
        db_session, incident, config, framework="dora", stage="dora_initial", actor=user
    )
    lines = {
        line.split(": ", 1)[0]: line.split(": ", 1)[1]
        for line in draft.content.splitlines()
        if line.startswith("- ") and "(UTC): " in line
    }
    # The official form writes its own times as ISO 8601 (2025/302, Annex II).
    assert (
        "- **2.2 Date and time of detection of the major ICT-related incident:** 2026-02-01T08:00:00\n"
        in (draft.content)
    )
    due = lines["- Initial notification due (UTC)"]
    expected = clock_service.compute_incident_clocks(incident, run)["dora"]
    initial = next(d for d in expected.deadlines if d.label == "Initial notification")
    assert due == initial.due_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")
    for value in lines.values():
        assert value.startswith("[PLACEHOLDER") or re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", value)
