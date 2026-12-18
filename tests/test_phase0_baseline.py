"""Phase 0 baseline for the improvement brief (December 2026).

One section per brief item. A test marked `xfail(strict=True)` states the
behaviour the brief asks for and fails today, so it reproduces the problem.
When the item is fixed the test starts passing, strict mode turns that into
a failure, and the marker must be removed in the same change. Tests without
the marker pin behaviour the brief says is already right, or that a fix
must not break.

Problem letters (A to L) are the brief's reconstruction of Review 3's list.
docs/phase0-status.md has the status table these tests back.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import pytest
from conftest import (
    CONFIRM_REASON,
    DEMO_WEBHOOK_PAYLOAD,
    DORA_V2_NOT_MET,
    PASSWORD,
    SENT_FILE_SHA256,
    USERS,
    WEBHOOK_TOKEN,
    approve_checks,
    bearer,
    classify_and_confirm,
    post_webhook,
    ready_to_send,
)
from sqlalchemy import select, update

from app.audit.service import verify_full_trail
from app.auth.security import hash_password
from app.clocks import compute_gdpr_clock
from app.config import Settings
from app.models import (
    AuditEvent,
    ClassificationRun,
    CustomerConfig,
    Draft,
    Incident,
    IncidentSource,
    IncidentStatus,
    Role,
    User,
)
from app.models.customer_config import SINGLETON_ID
from app.notifications import NotificationFailed
from app.services import approval_service, clock_service, draft_service, incident_service, reminder_service

# Hour 0 is awareness, a Tuesday, so every time below lands on a working day.
AWARE = datetime(2026, 2, 3, 8, 0, tzinfo=UTC)


def hour(n: float) -> datetime:
    return AWARE + timedelta(hours=n)


MAJOR = dict(DEMO_WEBHOOK_PAYLOAD["facts"])  # DORA major: critical services + malicious access
# Below every DORA Article 9 threshold and with no critical service affected.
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


def _world(db, facts, *, detected=None, aware=AWARE, **config):
    user = User(
        email="cara@x.io", full_name="Cara", hashed_password=hash_password("pw"), role=Role.COMPLIANCE
    )
    db.add_all([user, CustomerConfig(id=SINGLETON_ID, entity_name="Acme", **config)])
    db.commit()
    incident = incident_service.create_incident(
        db,
        title="Outage",
        source=IncidentSource.MANUAL,
        facts=facts,
        detected_at=detected,
        awareness_at=aware,
        created_by=user,
    )
    return user, incident


@contextmanager
def _clock_at(monkeypatch, when: datetime):
    """Make the incident service believe it is `when`. Confirmation stamps
    the current time, so this is how a test confirms at hour N."""

    class _Fixed(datetime):
        @classmethod
        def now(cls, tz=None):
            return when

    with monkeypatch.context() as patch:
        patch.setattr(incident_service, "datetime", _Fixed)
        yield


def _classify_and_confirm_at(db, monkeypatch, incident, user, when) -> ClassificationRun:
    run = incident_service.run_classification(db, incident, user)
    with _clock_at(monkeypatch, when):
        incident_service.confirm_classification(db, incident, run.id, user, reason=CONFIRM_REASON)
    return run


def _initial_due(incident, run) -> datetime:
    return clock_service.compute_incident_clocks(incident, run)["dora"].deadlines[0].due_at


# --- C1 (A): the DORA 4-hour clock anchors to classification as major --------


@pytest.mark.parametrize(
    ("classified_hour", "due_hour"),
    [(2, 6), (23, 24), (30, 34)],
    ids=["major-at-h2", "major-at-h23-capped", "major-at-h30-late"],
)
def test_c1_initial_notification_from_classification_as_major(
    db_session, monkeypatch, classified_hour, due_hour
):
    user, incident = _world(db_session, MAJOR)
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(classified_hour))
    assert _initial_due(incident, run) == hour(due_hour)


def test_c1_not_reportable_first_then_major_runs_from_the_major_call(db_session, monkeypatch):
    user, incident = _world(db_session, NOT_MAJOR)
    first = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(3))
    assert first.results["dora"]["result"] == "not_reportable"

    incident_service.update_facts(db_session, incident, facts=MAJOR, actor=user)
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(30))
    assert run.results["dora"]["result"] == "reportable"

    due = _initial_due(incident, run)
    assert due > hour(31), "shown as overdue one hour after the major call"
    assert due == hour(34)


# --- C2 (J): settings edits must not move existing deadlines -----------------

SAT = datetime(2026, 2, 7, 7, 0, tzinfo=UTC)  # aware Saturday 08:00 Helsinki/Amsterdam winter time


@pytest.mark.parametrize(
    "edit",
    [{"entity_type": "credit_institution"}, {"member_state": ""}, {"nis2_identified_entity": True}],
    ids=["entity-type", "member-state", "nis2-identified"],
)
def test_c2_settings_edit_leaves_past_deadlines_alone(db_session, monkeypatch, edit):
    user, incident = _world(
        db_session, MAJOR, aware=SAT, member_state="NL", entity_type="investment_firm", regimes=["dora"]
    )
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, SAT + timedelta(hours=1))
    before = _initial_due(incident, run)
    assert before == datetime(2026, 2, 9, 11, 0, tzinfo=UTC)  # moved to Monday noon CET (relief applies)

    config = db_session.get(CustomerConfig, SINGLETON_ID)
    for name, value in edit.items():
        setattr(config, name, value)
    db_session.commit()

    assert _initial_due(incident, run) == before


def test_c2_gdpr_high_risk_flag_comes_from_the_confirmed_snapshot(db_session, monkeypatch):
    user, incident = _world(db_session, MAJOR)  # breach_likely_high_risk_to_individuals: True
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(1))
    incident_service.update_facts(
        db_session,
        incident,
        facts={**MAJOR, "breach_likely_high_risk_to_individuals": False},
        actor=user,
    )
    gdpr = clock_service.compute_incident_clocks(incident, run)["gdpr"]
    assert gdpr.data_subject_notification_required is True


# --- C3 (B, G): a confirmed decision must not go stale silently --------------


def test_c3_material_fact_change_reopens_the_decision(db_session, monkeypatch):
    user, incident = _world(db_session, NOT_MAJOR)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(3))

    incident_service.update_facts(db_session, incident, facts=MAJOR, actor=user)

    assert incident.status is not IncidentStatus.CONFIRMED, "still shown as a settled decision"
    due = reminder_service.find_due_reminders(db_session, hour(21), timedelta(hours=2), timedelta(hours=4))
    assert [r for r in due if r.incident.id == incident.id], "no reminder resumes"


def _confirmed_webhook_incident(client, facts) -> str:
    incident_id = post_webhook(client, {**DEMO_WEBHOOK_PAYLOAD, "facts": facts})["id"]
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    return incident_id


def _repeat(client, facts):
    resp = client.post(
        "/webhook/incidents",
        json={**DEMO_WEBHOOK_PAYLOAD, "facts": facts},
        headers={"X-Webhook-Token": WEBHOOK_TOKEN},
    )
    assert resp.status_code == 200 and resp.json()["repeat_delivery"], resp.text
    return resp.json()


def test_c3_repeat_alert_crossing_a_threshold_reopens_the_decision(app_client):
    _confirmed_webhook_incident(app_client, NOT_MAJOR)
    assert _repeat(app_client, MAJOR)["status"] != IncidentStatus.CONFIRMED.value


def test_c3_repeat_alert_with_nothing_new_leaves_the_decision(app_client):
    incident_id = _confirmed_webhook_incident(app_client, NOT_MAJOR)
    body = _repeat(app_client, NOT_MAJOR)
    assert body["id"] == incident_id and body["status"] == IncidentStatus.CONFIRMED.value


# --- C4 (C): closing must not drop open obligations --------------------------


def _login(client, role):
    resp = client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})
    assert resp.status_code in (200, 303), resp.text


def _close(client, incident_id, path):
    if path == "api":
        return client.post(f"/api/incidents/{incident_id}/close", headers=bearer(client, "analyst"))
    _login(client, "analyst")
    return client.post(f"/incidents/{incident_id}/close", follow_redirects=False)


def _status(client, incident_id) -> str:
    return client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "compliance")).json()["status"]


@pytest.mark.parametrize("path", ["api", "dashboard"])
def test_c4_cannot_close_with_open_deadlines(app_client, path):
    incident_id = _confirmed_webhook_incident(app_client, MAJOR)  # DORA and GDPR deadlines open
    resp = _close(app_client, incident_id, path)
    assert _status(app_client, incident_id) != IncidentStatus.CLOSED.value
    if path == "api":
        assert resp.status_code == 409


def test_c4_closing_without_open_obligations_still_works(app_client):
    facts = {**NOT_MAJOR, "personal_data_involved": False, "severe_operational_disruption": False}
    incident_id = _confirmed_webhook_incident(app_client, facts)
    approve_checks(app_client, incident_id)  # GDPR: breach without risk needs a second person (C6)
    assert _close(app_client, incident_id, "api").status_code == 200
    assert _status(app_client, incident_id) == IncidentStatus.CLOSED.value


# --- C5 (E): one permission policy for the dashboard and the API -------------


def _incident_with_draft(client) -> tuple[str, dict]:
    incident_id = _confirmed_webhook_incident(client, MAJOR)
    resp = client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "dora", "stage": "dora_initial"},
        headers=bearer(client, "compliance"),
    )
    assert resp.status_code == 201, resp.text
    return incident_id, resp.json()


def _drafts(client, incident_id) -> list[dict]:
    return client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "compliance")).json()["drafts"]


def test_c5_api_refuses_an_analyst_recording_a_submission(app_client):
    incident_id, draft = _incident_with_draft(app_client)
    resp = app_client.post(
        f"/api/incidents/{incident_id}/drafts/{draft['id']}/submitted", headers=bearer(app_client, "analyst")
    )
    assert resp.status_code == 403


@pytest.mark.parametrize("action", ["submitted", "generate", "edit", "export"])
def test_c5_dashboard_refuses_what_the_api_refuses_an_analyst(app_client, action):
    incident_id, draft = _incident_with_draft(app_client)
    _login(app_client, "analyst")
    base = f"/incidents/{incident_id}/drafts"
    if action == "submitted":
        app_client.post(f"{base}/{draft['id']}/submitted", follow_redirects=False)
        assert all(d["submitted_at"] is None for d in _drafts(app_client, incident_id))
    elif action == "generate":
        app_client.post(base, data={"framework": "dora", "stage": "dora_initial"}, follow_redirects=False)
        assert len(_drafts(app_client, incident_id)) == 1
    elif action == "edit":
        app_client.post(f"{base}/{draft['id']}/edit", data={"content": "changed"}, follow_redirects=False)
        assert _drafts(app_client, incident_id)[0]["content"] == draft["content"]
    else:
        resp = app_client.post(f"{base}/{draft['id']}/export", data={"fmt": "pdf"}, follow_redirects=False)
        assert "attachment" not in resp.headers.get("content-disposition", "")


# --- C6 (K): a second person for risky decisions ------------------------------
# Owner's answer: the decision applies at once, so no clock waits for an
# approval; a second person checks it, and one person on duty may settle it
# alone with a reason (the emergency path). Full tests: test_second_person.py.


def test_c6_borderline_not_reportable_needs_a_second_person(db_session, monkeypatch):
    borderline = {**NOT_MAJOR, "critical_services_affected": True}  # one DORA condition met
    user, incident = _world(db_session, borderline)
    run = incident_service.run_classification(db_session, incident, user)
    assert run.results["dora"]["result"] == "not_reportable"
    assert "dora.critical_services" in run.results["dora"]["fired_rules"]
    with pytest.raises(approval_service.ApprovalReasonError, match="second person"):
        incident_service.confirm_classification(db_session, incident, run.id, user)

    with _clock_at(monkeypatch, hour(1)):
        incident_service.confirm_classification(
            db_session, incident, run.id, user, reason="Only the test tenant was reached."
        )
    assert incident.status is IncidentStatus.CONFIRMED  # applies at once
    (check,) = incident.approvals
    assert check.is_open and check.payload["frameworks"] == ["dora"]
    # Until someone else checks it, DORA keeps its provisional deadline.
    assert [p.framework for p in clock_service.provisional_deadlines(incident, {})] == ["dora"]


# --- C7: NIS2 anchor follows national law (Finland: detection) ---------------

NIS2_FACTS = {**NOT_MAJOR, "severe_operational_disruption": True}


def _nis2_clock(db, monkeypatch, member_state):
    user, incident = _world(
        db,
        NIS2_FACTS,
        detected=hour(0),
        aware=hour(10),
        member_state=member_state,
        entity_type="nis2_entity",
        regimes=["nis2"],
    )
    run = _classify_and_confirm_at(db, monkeypatch, incident, user, hour(11))
    clock = clock_service.compute_incident_clocks(incident, run)["nis2"]
    return {d.label: d.due_at for d in clock.deadlines}


def test_c7_directive_default_runs_from_awareness(db_session, monkeypatch):
    due = _nis2_clock(db_session, monkeypatch, "DE")
    assert due["Early warning"] == hour(10 + 24)
    assert due["Incident notification"] == hour(10 + 72)


def test_c7_finland_runs_from_detection(db_session, monkeypatch):
    due = _nis2_clock(db_session, monkeypatch, "FI")
    assert due["Early warning"] == hour(24)
    assert due["Incident notification"] == hour(72)


def test_c7_unknown_country_uses_the_earliest_anchor(db_session, monkeypatch):
    assert _nis2_clock(db_session, monkeypatch, "")["Early warning"] == hour(24)


# --- C8: an undecided incident shows a provisional clock ---------------------


@pytest.mark.parametrize("state", ["new", "classified-not-confirmed"])
def test_c8_undecided_incident_shows_a_provisional_deadline(app_client, state):
    incident_id = post_webhook(app_client)["id"]  # aware 2026-03-10 08:15 UTC
    if state != "new":
        app_client.post(f"/api/incidents/{incident_id}/classify", headers=bearer(app_client, "analyst"))
    _login(app_client, "analyst")
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "provisional" in page.lower()
    assert "2026-03-11 09:15" in page  # 24 hours after awareness, Brussels time


# --- H1 (F): a recorded submission is evidence -------------------------------


def test_h1_submission_with_placeholders_is_refused(app_client):
    incident_id, draft = _incident_with_draft(app_client)
    compliance = bearer(app_client, "compliance")
    edited = app_client.patch(
        f"/api/incidents/{incident_id}/drafts/{draft['id']}",
        json={"content": draft["content"] + "\n[PLACEHOLDER: authority reference]"},
        headers=compliance,
    )
    assert edited.status_code == 200 and edited.json()["placeholders"], edited.text
    resp = app_client.post(f"/api/incidents/{incident_id}/drafts/{draft['id']}/submitted", headers=compliance)
    assert resp.status_code == 409
    assert all(d["submitted_at"] is None for d in _drafts(app_client, incident_id))


def test_h1_submission_records_the_authoritys_time(app_client):
    incident_id, draft = _incident_with_draft(app_client)
    compliance = bearer(app_client, "compliance")
    ready_to_send(app_client, incident_id, draft["id"], compliance)  # approved, no placeholders
    resp = app_client.post(
        f"/api/incidents/{incident_id}/drafts/{draft['id']}/submitted",
        json={
            "submitted_at": "2026-03-10T10:00:00+00:00",
            "authority_reference": "REF-1",
            "sent_file_sha256": SENT_FILE_SHA256,
        },
        headers=compliance,
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["submitted_at"].startswith("2026-03-10T10:00:00")


# --- H2 (H): webhook senders are trusted too much ----------------------------


@pytest.mark.xfail(strict=True, reason="H2 (H): the sender sets the legal awareness time")
def test_h2_sender_cannot_set_the_awareness_time(app_client):
    body = post_webhook(app_client)  # claims awareness 2026-03-10 08:15 UTC
    assert not (body["awareness_at"] or "").startswith("2026-03-10T08:15")


# --- H3 (K): a failed reminder channel is not "sent" -------------------------


class _Channel:
    def __init__(self, name, fail=False):
        self.name, self.fail, self.sent = name, fail, []

    def send(self, subject, text):
        if self.fail:
            raise NotificationFailed("down")
        self.sent.append(subject)


@pytest.mark.xfail(strict=True, reason="H3 (K): one working channel counts as sent for all")
def test_h3_failed_channel_is_retried(db_session, monkeypatch):
    user, incident = _world(db_session, MAJOR)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(1))
    now = hour(6)  # DORA initial notification (due hour 5) is overdue
    slack, email = _Channel("webhook"), _Channel("email", fail=True)
    assert reminder_service.send_due_reminders(db_session, [slack, email], now=now, settings=Settings())

    email.fail = False
    reminder_service.send_due_reminders(
        db_session, [slack, email], now=now + timedelta(minutes=5), settings=Settings()
    )
    assert email.sent, "the channel that failed never gets the reminder"


# --- H4 (D): the chain covers the records behind decisions -------------------


@pytest.mark.xfail(strict=True, reason="H4 (D): a direct database edit to decision inputs still verifies")
@pytest.mark.parametrize("target", ["facts", "awareness_at", "raw_payload", "classification_snapshot"])
def test_h4_raw_edit_to_decision_inputs_fails_verification(db_session, monkeypatch, target):
    user, incident = _world(db_session, MAJOR)
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(1))
    assert verify_full_trail(db_session).ok

    if target == "classification_snapshot":
        stmt = (
            update(ClassificationRun).where(ClassificationRun.id == run.id).values(facts_snapshot=NOT_MAJOR)
        )
    else:
        value = {"facts": NOT_MAJOR, "awareness_at": hour(-48), "raw_payload": {"forged": True}}[target]
        stmt = update(Incident).where(Incident.id == incident.id).values({target: value})
    db_session.execute(stmt)
    db_session.commit()

    assert not verify_full_trail(db_session).ok


# --- H5 (I): no personal data in permanent audit records ---------------------

PERSONAL_TITLE = "Mailbox of Jane Example compromised"


def _event_text(db) -> list[str]:
    return [f"{e.summary} {e.payload}" for e in db.execute(select(AuditEvent)).scalars()]


@pytest.mark.xfail(strict=True, reason="H5 (I): incident titles are written into audit summaries")
def test_h5_incident_title_is_not_in_the_audit_trail(db_session):
    user = User(email="a@x.io", full_name="A", hashed_password=hash_password("pw"), role=Role.ANALYST)
    db_session.add(user)
    db_session.commit()
    incident_service.create_incident(
        db_session, title=PERSONAL_TITLE, source=IncidentSource.MANUAL, created_by=user
    )
    assert not [t for t in _event_text(db_session) if "Jane Example" in t]


@pytest.mark.xfail(strict=True, reason="H5 (I): fact values are copied into audit payloads")
def test_h5_fact_values_are_not_in_the_audit_trail(db_session):
    user, incident = _world(db_session, MAJOR)
    incident_service.update_facts(
        db_session, incident, facts={**MAJOR, "data_subjects_affected_count": 98765}, actor=user
    )
    assert not [t for t in _event_text(db_session) if "98765" in t]


# --- H6: one incident, several obligations ------------------------------------


def test_h6_one_incident_gets_dora_and_gdpr_clocks(db_session, monkeypatch):
    user, incident = _world(db_session, MAJOR)
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(1))
    assert {"dora", "gdpr"} <= set(clock_service.compute_incident_clocks(incident, run))


# --- M11: ESA Q&A 2026_7779, both halves of Article 8(1) ---------------------


def _dora_result(db, facts):
    user, incident = _world(db, facts)
    return incident_service.run_classification(db, incident, user).results["dora"]


def test_m11_malicious_access_meets_the_critical_services_criterion(db_session):
    result = _dora_result(
        db_session, {**NOT_MAJOR, "critical_services_affected": False, "malicious_unauthorised_access": True}
    )
    assert "dora.critical_services" in result["fired_rules"]


def test_m11_critical_services_alone_is_not_major(db_session):
    result = _dora_result(db_session, {**NOT_MAJOR, "critical_services_affected": True})
    assert result["result"] == "not_reportable"


def test_m11_malicious_access_alone_is_major(db_session):
    """The owner's decision (18 December 2026): one fact answers both halves
    of Article 8(1), the critical-services criterion and Article 9(5)(b).
    "May result in data losses" is not asked separately."""
    result = _dora_result(
        db_session, {**NOT_MAJOR, "critical_services_affected": False, "malicious_unauthorised_access": True}
    )
    assert result["result"] == "reportable"
    assert {"dora.critical_services", "dora.malicious_access"} <= set(result["fired_rules"])


def test_m11_the_question_covers_access_through_an_ict_provider():
    from app.schemas.facts import FACT_FIELDS

    label = next(f.label for f in FACT_FIELDS if f.name == "malicious_unauthorised_access")
    assert "ICT third-party service provider" in label


# --- Keep-list gaps ------------------------------------------------------------


def test_keep_gdpr_notice_to_individuals_never_gets_a_72_hour_deadline():
    clock = compute_gdpr_clock(AWARE, high_risk_to_individuals=True)
    assert clock.data_subject_notification_required
    assert [d.label for d in clock.deadlines] == ["Supervisory authority notification"]


def test_keep_drafts_need_a_named_confirmation(db_session):
    user, incident = _world(db_session, MAJOR)
    config = db_session.get(CustomerConfig, SINGLETON_ID)
    with pytest.raises(draft_service.DraftNotAllowedError):
        draft_service.generate_incident_draft(
            db_session, incident, None, config, framework="dora", stage="dora_initial", actor=user
        )
    assert db_session.scalar(select(Draft).where(Draft.incident_id == incident.id)) is None
