"""C1 and C2: every deadline runs from a recorded event, under the profile
frozen at confirmation, and each change to the deadlines is kept as a version.

The brief's four C1 cases (awareness at h0) live in test_phase0_baseline.py:
major at h2 is due h6, at h23 due h24 (cap), at h30 due h34, and "not
reportable" at h3 then major at h30 is due h34 and not overdue.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from urllib.parse import unquote

import pytest
from conftest import (
    DEMO_WEBHOOK_PAYLOAD,
    PASSWORD,
    USERS,
    bearer,
    classify_and_confirm,
    post_webhook,
    readable,
    record_sent,
)
from sqlalchemy import select
from test_phase0_baseline import (
    MAJOR,
    NOT_MAJOR,
    _classify_and_confirm_at,
    _clock_at,
    _initial_due,
    _world,
    hour,
)

from app.audit.service import verify_full_trail
from app.models import AuditEvent, CustomerConfig
from app.models.customer_config import SINGLETON_ID
from app.services import clock_service, deadline_service, draft_service, incident_service, profile_service

FINNISH_BANK = {"member_state": "FI", "entity_type": "credit_institution", "regimes": ["dora", "gdpr"]}
REASON = "Entity type was entered wrongly at onboarding; we are a credit institution."


def _events(db, incident, event_type):
    return list(
        db.execute(
            select(AuditEvent)
            .where(AuditEvent.incident_id == incident.id, AuditEvent.event_type == event_type)
            .order_by(AuditEvent.seq)
        ).scalars()
    )


# --- C1: anchors ----------------------------------------------------------------


def test_confirming_the_same_run_again_keeps_the_major_call(db_session, monkeypatch):
    user, incident = _world(db_session, MAJOR)
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(2))
    with _clock_at(monkeypatch, hour(9)):
        incident_service.confirm_classification(db_session, incident, run.id, user)
    assert run.confirmed_at == hour(2)
    assert _initial_due(incident, run) == hour(6)


def test_major_then_not_then_major_runs_from_the_first_major_call(db_session, monkeypatch):
    user, incident = _world(db_session, MAJOR)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(2))
    incident_service.update_facts(db_session, incident, facts=NOT_MAJOR, actor=user)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(5))
    incident_service.update_facts(db_session, incident, facts=MAJOR, actor=user)
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(30))
    assert clock_service.dora_classified_as_major_at(incident) == hour(2)
    assert _initial_due(incident, run) == hour(6)


def test_each_clock_says_what_it_runs_from(db_session, monkeypatch):
    user, incident = _world(db_session, MAJOR, **FINNISH_BANK)
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(2))
    clocks = clock_service.compute_incident_clocks(incident, run)
    dora, gdpr = clocks["dora"], clocks["gdpr"]
    assert (dora.anchor_event, dora.anchor_at) == ("classified_as_major", hour(2))
    assert (gdpr.anchor_event, gdpr.anchor_at) == ("awareness", hour(0))
    assert dora.rule_version == "dora_v2" and dora.profile_version == 1
    assert "2025/301" in dora.method and "33(1)" in gdpr.method


def test_time_from_awareness_to_major_is_shown(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id = post_webhook(app_client)["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    body = app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()
    major_at = datetime.fromisoformat(body["dora_classified_as_major_at"])
    awareness = datetime.fromisoformat(body["awareness_at"])
    assert body["minutes_from_awareness_to_major"] == int((major_at - awareness).total_seconds() // 60)
    dora = body["clocks"]["frameworks"]["dora"]
    assert (
        dora["anchor_event"] == "classified_as_major"
        and dora["anchor_at"] == body["dora_classified_as_major_at"]
    )

    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "Classified as DORA major" in page and "after awareness" in page
    assert "The clock runs from classified as major" in page


# --- C1: deadline versions ---------------------------------------------------------


def test_deadlines_change_only_on_governing_events_and_every_version_is_kept(db_session, monkeypatch):
    user, incident = _world(db_session, MAJOR)
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(2))
    [first] = deadline_service.history(db_session, incident)
    assert first.payload["version"] == 1 and first.payload["trigger"] == "classification confirmed"
    dora = first.payload["clocks"]["dora"]
    assert dora["anchor_event"] == "classified_as_major" and dora["profile_version"] == 1
    assert dora["deadlines"][0]["due_at"] == hour(6).isoformat()

    # Not governing: re-confirming the same run, a fact edit, a settings edit.
    with _clock_at(monkeypatch, hour(3)):
        incident_service.confirm_classification(db_session, incident, run.id, user)
    incident_service.update_facts(db_session, incident, facts={**MAJOR, "downtime_minutes": 999}, actor=user)
    db_session.get(CustomerConfig, SINGLETON_ID).member_state = "FI"
    db_session.commit()
    assert len(deadline_service.history(db_session, incident)) == 1

    # Governing: a recorded submission, a new awareness time.
    config = db_session.get(CustomerConfig, SINGLETON_ID)
    draft = draft_service.generate_incident_draft(
        db_session, incident, config, framework="dora", stage="dora_initial", actor=user
    )
    record_sent(db_session, draft, user, submitted_at=hour(5))
    incident_service.update_facts(
        db_session, incident, facts=incident.facts, awareness_at=hour(0) - timedelta(hours=1), actor=user
    )
    versions = deadline_service.history(db_session, incident)
    assert [v.payload["version"] for v in versions] == [1, 2, 3]
    assert "dora_initial v1 recorded as submitted" in versions[1].payload["trigger"]
    assert "awareness" in versions[2].payload["trigger"]
    assert versions[0].payload["clocks"]["dora"]["deadlines"][0]["due_at"] == hour(6).isoformat()
    assert verify_full_trail(db_session).ok


def test_the_page_shows_the_deadline_history(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id = post_webhook(app_client)["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    new_awareness = "2026-03-10T07:00:00+00:00"
    resp = app_client.patch(
        f"/api/incidents/{incident_id}/facts",
        json={"facts": DEMO_WEBHOOK_PAYLOAD["facts"], "awareness_at": new_awareness},
        headers=compliance,
    )
    assert resp.status_code == 200, resp.text
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "Deadline history" in page and "Version 2" in page and "Version 1" in page
    assert "after a change to the detection or awareness time" in page


# --- C2: the frozen profile --------------------------------------------------------


def test_the_profile_is_frozen_at_the_first_confirmation(db_session, monkeypatch):
    user, incident = _world(db_session, MAJOR, **FINNISH_BANK)
    assert incident.regulatory_profile is None
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(2))
    profile = incident.regulatory_profile
    assert profile["member_state"] == "FI" and profile["entity_type"] == "credit_institution"
    assert (profile["version"], profile["source"]) == (1, "confirmation")
    assert run.profile["member_state"] == "FI"

    config = db_session.get(CustomerConfig, SINGLETON_ID)
    config.regimes, config.entity_type = ["dora", "nis2", "gdpr"], "other_dora_financial_entity"
    db_session.commit()
    rerun = incident_service.run_classification(db_session, incident, user)
    assert rerun.profile["entity_type"] == "credit_institution"  # the frozen one, not today's settings
    assert rerun.results["nis2"]["result"] == "not_applicable"


def test_drafts_use_the_frozen_profile_and_the_confirmed_facts(db_session, monkeypatch):
    user, incident = _world(db_session, MAJOR, **FINNISH_BANK)
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(2))
    config = db_session.get(CustomerConfig, SINGLETON_ID)
    config.member_state = "SE"
    db_session.commit()
    incident_service.update_facts(
        db_session, incident, facts={**MAJOR, "breach_likely_high_risk_to_individuals": False}, actor=user
    )
    context = draft_service._build_context(
        incident, run, config, "dora", "dora_initial", rest_to_follow=False, now=hour(3)
    )
    assert context["customer"]["member_state"] == "FI"
    assert context["timestamps"]["classified_as_major_at"] == "2026-02-03 10:00:00"
    context = draft_service._build_context(
        incident, run, config, "gdpr", "gdpr_article_33", rest_to_follow=False, now=hour(3)
    )
    assert context["gdpr"]["to_be_told"] is True


def test_compliance_corrects_a_frozen_profile_and_the_deadlines_follow(app_client):
    admin, compliance = bearer(app_client, "admin"), bearer(app_client, "compliance")
    app_client.patch(
        "/api/config",
        json={"member_state": "NL", "entity_type": "investment_firm", "regimes": ["dora", "gdpr"]},
        headers=admin,
    )
    # Aware and found major on Saturday morning: weekend relief moves the
    # initial notification to Monday for an investment firm, not for a bank.
    payload = {
        **DEMO_WEBHOOK_PAYLOAD,
        "detected_at": "2026-03-14T08:00:00Z",
        "awareness_at": "2026-03-14T08:15:00Z",
    }
    incident_id = post_webhook(app_client, payload)["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    from app.database import get_session_factory
    from app.models import Incident

    with get_session_factory()() as session:
        (run,) = [r for r in session.get(Incident, incident_id).classification_runs if r.is_confirmed]
        run.confirmed_at = datetime(2026, 3, 14, 9, 0, tzinfo=UTC)
        session.commit()

    def initial_due():
        body = app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()
        return body, body["clocks"]["frameworks"]["dora"]["deadlines"][0]["due_at"]

    _, before = initial_due()
    assert before == "2026-03-16T11:00:00+00:00"  # Monday noon CET

    url = f"/api/incidents/{incident_id}/profile"
    correction = {"entity_type": "credit_institution", "reason": REASON}
    assert app_client.post(url, json=correction, headers=bearer(app_client, "analyst")).status_code == 403
    short = app_client.post(url, json={**correction, "reason": "typo"}, headers=compliance)
    assert short.status_code == 422 and "at least 20" in short.json()["detail"]
    same = app_client.post(url, json={"entity_type": "investment_firm", "reason": REASON}, headers=compliance)
    assert same.status_code == 422 and "Nothing changed" in same.json()["detail"]
    bad = app_client.post(url, json={"member_state": "Finland", "reason": REASON}, headers=compliance)
    assert bad.status_code == 422

    resp = app_client.post(url, json=correction, headers=compliance)
    assert resp.status_code == 200, resp.text
    profile = resp.json()["regulatory_profile"]
    assert (profile["version"], profile["source"], profile["reason"]) == (2, "correction", REASON)
    body, after = initial_due()
    assert after == "2026-03-14T13:00:00+00:00"  # no relief for a credit institution
    assert body["clocks"]["frameworks"]["dora"]["profile_version"] == 2

    trail = readable(
        app_client.get(f"/api/incidents/{incident_id}/audit", headers=compliance).json()["events"]
    )
    [corrected] = [e for e in trail if e["event_type"] == "profile.corrected"]
    assert corrected["payload"]["from"]["entity_type"] == "investment_firm"
    assert corrected["payload"]["to"]["entity_type"] == "credit_institution"
    versions = [e for e in trail if e["event_type"] == "deadlines.calculated"]
    assert [v["payload"]["version"] for v in versions][-1] >= 2
    assert "regulatory profile corrected to version 2" in versions[-1]["payload"]["trigger"]

    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    page = app_client.get(f"/incidents/{incident_id}").text
    assert (
        "Version 2: Credit institution" in page
        and "The confirmed classification used an earlier version" in page
    )
    dashboard = app_client.get("/dashboard").text
    assert "Profile corrected: re-run classification" in dashboard


def test_the_dashboard_correction_form(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id = post_webhook(app_client)["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    page = app_client.get(f"/incidents/{incident_id}").text
    assert 'action="/incidents/' + incident_id + '/profile"' in page
    form = {
        **{"entity_type": "credit_institution", "member_state": "fi", "regimes": ["dora", "gdpr"]},
        "reason": REASON,
    }
    resp = app_client.post(f"/incidents/{incident_id}/profile", data=form, follow_redirects=False)
    # Unset applicability evaluated NIS2 in case; a bank drops it, so a
    # second person checks the correction before it applies (brief item C6).
    assert "held for a second person" in unquote(resp.headers["location"])
    body = app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()
    assert body["regulatory_profile"]["version"] == 1
    (check,) = [c for c in body["approvals"] if c["kind"] == "profile_correction"]
    resp = app_client.post(f"/api/approvals/{check['id']}/approve", headers=bearer(app_client, "admin"))
    assert resp.status_code == 200, resp.text
    profile = app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()["regulatory_profile"]
    assert profile["member_state"] == "FI" and profile["regimes"] == ["dora", "gdpr"]
    assert profile["version"] == 2

    app_client.cookies.clear()
    app_client.post("/login", data={"username": USERS["analyst"][0], "password": PASSWORD})
    assert "/profile" not in app_client.get(f"/incidents/{incident_id}").text


def test_an_unconfirmed_incident_has_no_profile_to_correct(db_session):
    user, incident = _world(db_session, MAJOR)
    with pytest.raises(profile_service.ProfileCorrectionError, match="frozen when the classification"):
        profile_service.correct(
            db_session, incident, actor=user, changes={"member_state": "FI"}, reason=REASON
        )


def test_old_runs_without_a_profile_are_not_flagged_behind(db_session, monkeypatch):
    user, incident = _world(db_session, MAJOR)
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(2))
    run.profile = None  # as made before migration 0012
    db_session.commit()
    assert not profile_service.run_is_behind(incident, run)
    profile_service.correct(db_session, incident, actor=user, changes={"member_state": "FI"}, reason=REASON)
    assert profile_service.run_is_behind(incident, run)


def test_a_profile_filled_in_at_an_upgrade_is_never_shown_as_recorded(app_client):
    """Migration 0012 gave incidents confirmed before it a profile made from
    the settings of that day. The deadlines computed under it say so."""
    from app.database import get_session_factory
    from app.models import Incident

    incident = post_webhook(app_client)
    classify_and_confirm(app_client, incident["id"], bearer(app_client, "compliance"))
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    note = "filled in when Corvin was upgraded, not recorded at confirmation"
    assert note not in app_client.get(f"/incidents/{incident['id']}").text
    with get_session_factory()() as db:
        row = db.get(Incident, incident["id"])
        row.regulatory_profile = {**row.regulatory_profile, "source": "backfilled", "reason": "Upgrade"}
        db.commit()
    assert note in app_client.get(f"/incidents/{incident['id']}").text
