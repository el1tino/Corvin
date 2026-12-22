"""What the dashboard says about each incident: the next action through the
whole workflow, urgency order, the summary counts, and that a deadline a
submitted notification has met is never reported as due again."""

from datetime import UTC, datetime, timedelta

import pytest
from conftest import DORA_V2_NOT_MET, filled, record_sent

from app.auth.security import hash_password
from app.models import CustomerConfig, IncidentSource, Role, User
from app.models.customer_config import SINGLETON_ID
from app.services import approval_service, clock_service, dashboard_service, draft_service, incident_service
from app.services.dashboard_service import relative_due

# Two Article 9 thresholds (clients > 10%, critical-function downtime > 2h)
# with critical services affected: a DORA major incident under ruleset v2.
DORA_ONLY = {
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
NOTHING_REPORTABLE = {**DORA_ONLY, "affected_clients_pct": 0, "critical_services_affected": False,
                      "downtime_minutes": 5}  # fmt: skip


@pytest.fixture()
def world(db_session):
    user = User(email="c@x.io", full_name="Cara", hashed_password=hash_password("pw"), role=Role.COMPLIANCE)
    config = CustomerConfig(id=SINGLETON_ID, entity_name="Acme")
    db_session.add_all([user, config])
    db_session.commit()
    return db_session, user, config


def _incident(db, user, title="Outage", facts=None, aware_hours_ago=None):
    awareness = datetime.now(UTC) - timedelta(hours=aware_hours_ago) if aware_hours_ago is not None else None
    return incident_service.create_incident(
        db,
        title=title,
        source=IncidentSource.MANUAL,
        facts=facts or {},
        awareness_at=awareness,
        created_by=user,
    )


def _second_person_agrees(db, incident):
    """An admin who neither created the incident nor confirmed it checks
    every open decision on it (brief item C6)."""
    admin = db.query(User).filter_by(email="a@x.io").one_or_none()
    if admin is None:
        admin = User(email="a@x.io", full_name="Ada", hashed_password=hash_password("pw"), role=Role.ADMIN)
        db.add(admin)
        db.commit()
    for check in list(incident.approvals):
        if check.is_open:
            approval_service.approve(db, check, actor=admin)
    db.refresh(incident)


def _confirm(db, incident, user, classified_hours_ago=None):
    run = incident_service.run_classification(db, incident, user)
    incident_service.confirm_classification(db, incident, run.id, user)
    if classified_hours_ago is not None:
        # Backdate the sign-off, as if it happened earlier and nobody
        # notified the authority since.
        backdated = datetime.now(UTC) - timedelta(hours=classified_hours_ago)
        incident.classification_confirmed_at = backdated
        run.confirmed_at = backdated  # the DORA clock runs from the major call (C1)
        db.commit()
    return run


def _row(incident, db):
    db.refresh(incident)
    return dashboard_service.build_row(incident, datetime.now(UTC))


# --- relative time -----------------------------------------------------------

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("delta", "text"),
    [
        (timedelta(hours=3, minutes=20), "in 3h 20m"),
        (timedelta(hours=3), "in 3h"),
        (timedelta(minutes=45), "in 45m"),
        (timedelta(seconds=30), "in under a minute"),
        (timedelta(days=2), "in 2d"),
        (-timedelta(days=2, hours=4, minutes=59), "overdue by 2d 4h"),
        (-timedelta(minutes=5), "overdue by 5m"),
    ],
)
def test_relative_due(delta, text):
    assert relative_due(NOW + delta, NOW) == text


# --- next action through the workflow -----------------------------------------


def test_next_action_follows_the_workflow_to_the_end(world):
    db, user, config = world
    incident = _incident(db, user, facts=DORA_ONLY, aware_hours_ago=30)
    assert _row(incident, db).next_action.label == "Run classification"

    run = incident_service.run_classification(db, incident, user)
    assert _row(incident, db).next_action.label == "Confirm classification"

    incident_service.update_facts(db, incident, facts={**DORA_ONLY, "downtime_minutes": 400}, actor=user)
    assert _row(incident, db).next_action.label == "Facts changed: re-run classification"

    run = _confirm(db, incident, user, classified_hours_ago=20)
    row = _row(incident, db)
    # Aware 30h ago and classified within 24h of that, so the 24h cap
    # governs and has passed: the next step is urgent.
    assert row.next_action.label == "Draft DORA initial notification"
    assert row.next_action.tone == "urgent" and row.is_overdue

    draft = draft_service.generate_incident_draft(
        db, incident, run, config, framework="dora", stage="dora_initial", actor=user
    )
    assert _row(incident, db).next_action.label == "Approve DORA initial notification"
    draft_service.edit_draft(db, draft, content=filled(draft.content), actor=user)
    draft_service.approve_draft(db, draft, actor=user)
    assert _row(incident, db).next_action.label == "Send DORA initial notification"

    record_sent(db, draft, user)
    # Recorded, but the milestone stays open until a second person checks it (C6).
    assert _row(incident, db).next_action.label == "Check a recorded submission"
    _second_person_agrees(db, incident)
    row = _row(incident, db)
    assert row.nearest.deadline.label == "Intermediate report"
    assert row.next_action.label == "Draft DORA intermediate report"
    assert not row.is_overdue  # 72h from the submission just recorded

    # The intermediate report is still due: closing is refused (C4), and a
    # closure with an exception keeps the deadline in front of people.
    with pytest.raises(incident_service.ClosureBlockedError):
        incident_service.close_incident(db, incident, actor=user)
    incident_service.close_incident(
        db,
        incident,
        actor=user,
        root_cause="software_fault",
        exception="reported_outside_corvin",
        justification="Intermediate report filed through the authority portal.",
    )
    action = _row(incident, db).next_action
    assert action.label == "Closed with an exception; DORA intermediate report still open"
    assert action.tone == "action"


def test_nothing_reportable_is_informational_not_an_action(world):
    db, user, _ = world
    incident = _incident(db, user, facts=NOTHING_REPORTABLE, aware_hours_ago=1)
    _confirm(db, incident, user)
    action = _row(incident, db).next_action
    assert action.tone == "info" and "close when resolved" in action.label


def test_confirmed_without_awareness_asks_for_it(world):
    db, user, _ = world
    incident = _incident(db, user, facts=DORA_ONLY)  # no awareness time recorded
    _confirm(db, incident, user)
    assert _row(incident, db).next_action.label == "Set the awareness time to start the clocks"


# --- the met-deadline bug ----------------------------------------------------


def test_submitted_milestone_is_never_reported_as_due_again(world):
    db, user, config = world
    incident = _incident(db, user, facts=DORA_ONLY, aware_hours_ago=48)
    run = _confirm(db, incident, user)
    draft = draft_service.generate_incident_draft(
        db, incident, run, config, framework="dora", stage="dora_initial", actor=user
    )
    record_sent(db, draft, user)
    _second_person_agrees(db, incident)

    clocks = clock_service.compute_incident_clocks(incident, run)
    outstanding = clock_service.outstanding_deadlines(incident, clocks)
    assert ("dora", "Initial notification") in clock_service.met_milestones(incident)
    assert all(o.deadline.label != "Initial notification" for o in outstanding)
    assert [o.deadline.due_at for o in outstanding] == sorted(o.deadline.due_at for o in outstanding)


# --- ordering, counts, views ---------------------------------------------------


def test_urgency_order_summary_and_views(world):
    db, user, _ = world
    unclassified = _incident(db, user, title="unclassified")
    overdue = _incident(db, user, title="overdue", facts=DORA_ONLY, aware_hours_ago=30)
    _confirm(db, overdue, user, classified_hours_ago=20)
    soon = _incident(db, user, title="soon", facts=DORA_ONLY, aware_hours_ago=1)
    _confirm(db, soon, user)
    awaiting = _incident(db, user, title="awaiting", facts=DORA_ONLY, aware_hours_ago=1)
    incident_service.run_classification(db, awaiting, user)
    closed = _incident(db, user, title="closed")
    incident_service.close_incident(db, closed, actor=user, root_cause="software_fault")

    rows = [_row(i, db) for i in (unclassified, overdue, soon, awaiting, closed)]
    titles = lambda view: [r.incident.title for r in dashboard_service.filter_rows(rows, view)]  # noqa: E731

    # Overdue first, then the nearest deadline, then anything waiting on a person.
    assert titles("open")[:2] == ["overdue", "soon"]
    assert set(titles("open")[2:]) == {"unclassified", "awaiting"}
    assert titles("overdue") == ["overdue"]
    assert titles("due_soon") == ["soon"]
    assert titles("signoff") == ["awaiting"]
    assert titles("unclassified") == ["unclassified"]
    assert titles("closed") == ["closed"]
    assert titles("no-such-view") == titles("open")

    summary = dashboard_service.summarize(rows)
    assert (summary.open, summary.overdue, summary.due_soon, summary.signoff, summary.unclassified,
            summary.closed) == (4, 1, 1, 1, 1, 1)  # fmt: skip
