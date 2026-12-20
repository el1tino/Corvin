"""Which regimes apply is a property of the entity, set once by an admin.

- DORA financial entities report ICT incidents under DORA, not NIS2: NIS2
  Article 4(1) and recital 28 make DORA the sector-specific act. NIS2 then
  shows as "not applicable, DORA applies instead" unless an admin records
  a reason to evaluate it anyway, which is audited.
- GDPR is separate: it applies or not on its own, whatever DORA and NIS2 do.
- With nothing set, all three are evaluated and a warning says so.
"""

from datetime import UTC, datetime

import pytest
from conftest import DEMO_WEBHOOK_PAYLOAD, PASSWORD, USERS, bearer, classify_and_confirm, post_webhook
from sqlalchemy import select
from test_services_db import NIS2_FACTS, _setup

from app.models import AuditEvent, CustomerConfig, IncidentSource
from app.models.customer_config import SINGLETON_ID
from app.services import clock_service, draft_service, incident_service
from app.services.applicability_service import assess

ALL = ["dora", "nis2", "gdpr"]


# --- the rules ------------------------------------------------------------------


def test_nothing_set_evaluates_everything_with_a_warning():
    a = assess(entity_type=None, regimes=[], nis2_override_reason="")
    assert not a.configured and a.warning and "all three" in a.warning
    assert all(a.applies(fw) for fw in ALL)


def test_dora_financial_entity_is_not_assessed_under_nis2():
    a = assess(entity_type="credit_institution", regimes=ALL, nis2_override_reason="")
    assert a.configured and a.warning is None
    assert a.applies("dora") and a.applies("gdpr") and not a.applies("nis2")
    reason = a.frameworks["nis2"].reason
    assert "DORA applies instead" in reason and "Article 4" in reason


def test_override_brings_nis2_back_with_the_recorded_reason():
    a = assess(
        entity_type="credit_institution",
        regimes=ALL,
        nis2_override_reason="Also a DNS service provider under NIS2 Annex I",
    )
    assert a.applies("nis2")
    assert "Also a DNS service provider" in a.frameworks["nis2"].reason


def test_non_financial_entity_follows_the_selected_regimes():
    a = assess(entity_type="nis2_essential_entity", regimes=["nis2", "gdpr"], nis2_override_reason="")
    assert a.applies("nis2") and a.applies("gdpr") and not a.applies("dora")
    assert "not selected" in a.frameworks["dora"].reason


def test_gdpr_is_independent_of_dora_and_nis2():
    a = assess(entity_type="credit_institution", regimes=["dora"], nis2_override_reason="")
    assert not a.applies("gdpr") and "not selected" in a.frameworks["gdpr"].reason
    b = assess(entity_type="other", regimes=["gdpr"], nis2_override_reason="")
    assert b.applies("gdpr") and not b.applies("dora") and not b.applies("nis2")


# --- classification, clocks and drafts ---------------------------------------------


def _configure(db, **values):
    config = db.get(CustomerConfig, SINGLETON_ID)
    for key, value in values.items():
        setattr(config, key, value)
    db.commit()


def _new_incident(db, user, facts):
    """An incident not yet confirmed, so it follows today's settings (a
    confirmed one keeps the profile frozen at its confirmation)."""
    return incident_service.create_incident(
        db, title="Later outage", source=IncidentSource.MANUAL, facts=facts, created_by=user
    )


def test_not_applicable_framework_is_stored_and_starts_no_clock(db_session):
    user, config, _, _ = _setup(db_session)
    _configure(db_session, entity_type="credit_institution", regimes=ALL)
    incident = _new_incident(db_session, user, NIS2_FACTS)
    incident.awareness_at = datetime(2026, 2, 1, 8, 0, tzinfo=UTC)
    db_session.commit()
    run = incident_service.run_classification(db_session, incident, user)
    incident_service.confirm_classification(db_session, incident, run.id, user)

    nis2 = run.results["nis2"]
    assert nis2["result"] == "not_applicable"
    assert "DORA applies instead" in nis2["label"]
    assert run.results["dora"]["result"] == "reportable"
    assert (
        run.applicability["configured"] is True and run.applicability["entity_type"] == "credit_institution"
    )

    assert "nis2" not in clock_service.compute_incident_clocks(incident, run)
    with pytest.raises(draft_service.DraftNotAllowedError):
        draft_service.generate_incident_draft(
            db_session, incident, run, config, framework="nis2", stage="nis2_early_warning", actor=user
        )


def test_unset_applicability_is_recorded_on_the_run(db_session):
    user, _, incident, _ = _setup(db_session)
    run = incident_service.run_classification(db_session, incident, user)
    assert run.applicability["configured"] is False and "all three" in run.applicability["warning"]
    assert {fw: r["result"] != "not_applicable" for fw, r in run.results.items()} == dict.fromkeys(ALL, True)


# --- settings ---------------------------------------------------------------------


def test_api_validates_entity_type_and_regimes(app_client):
    admin = bearer(app_client, "admin")
    assert app_client.patch("/api/config", json={"entity_type": "bank-ish"}, headers=admin).status_code == 422
    assert (
        app_client.patch("/api/config", json={"regimes": ["dora", "sox"]}, headers=admin).status_code == 422
    )
    # A DORA financial entity must have DORA selected.
    resp = app_client.patch(
        "/api/config", json={"entity_type": "credit_institution", "regimes": ["gdpr"]}, headers=admin
    )
    assert resp.status_code == 422
    resp = app_client.patch(
        "/api/config", json={"entity_type": "credit_institution", "regimes": ["dora", "gdpr"]}, headers=admin
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["entity_type"] == "credit_institution" and body["regimes"] == ["dora", "gdpr"]
    assert body["applicability"]["frameworks"]["nis2"]["applies"] is False


def test_nis2_override_is_audited_with_the_admin_and_reason(app_client):
    admin = bearer(app_client, "admin")
    app_client.patch("/api/config", json={"entity_type": "credit_institution", "regimes": ALL}, headers=admin)
    resp = app_client.patch(
        "/api/config", json={"nis2_override_reason": "Also a cloud provider under NIS2"}, headers=admin
    )
    assert resp.status_code == 200
    trail = app_client.get("/api/audit", params={"kind": "settings"}, headers=admin).json()
    [event] = [
        e for e in trail
        if e["event_type"] == "config.updated" and "nis2_override_reason" in e["payload"]["changes"]
    ]  # fmt: skip
    assert event["payload"]["changes"]["nis2_override_reason"]["to"] == "Also a cloud provider under NIS2"
    assert "NIS2" in event["summary"] and "Ada Admin" in event["summary"]


def test_settings_page_and_incident_page_show_applicability(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id = post_webhook(app_client)["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    app_client.post("/login", data={"username": USERS["admin"][0], "password": PASSWORD})
    assert "all three" in app_client.get(f"/incidents/{incident_id}").text  # unset: warning

    page = app_client.get("/settings").text
    assert 'name="entity_type"' in page and 'name="regimes"' in page and 'name="nis2_override_reason"' in page
    form = {
        "entity_type": "credit_institution",
        "regimes": ["dora", "nis2", "gdpr"],
        "nis2_override_reason": "",
        "default_timezone": "Europe/Brussels",
    }
    resp = app_client.post("/settings", data=form, follow_redirects=False)
    assert resp.status_code == 303, resp.text

    # The confirmed incident keeps the profile frozen at its confirmation (C2)...
    rerun = app_client.post(f"/api/incidents/{incident_id}/classify", headers=compliance).json()
    assert rerun["latest_classification"]["applicability"]["configured"] is False
    # ...and a new one follows the new settings.
    later_id = post_webhook(app_client, {**DEMO_WEBHOOK_PAYLOAD, "source_reference": "later"})["id"]
    run = app_client.post(f"/api/incidents/{later_id}/classify", headers=compliance).json()
    assert run["latest_classification"]["results"]["nis2"]["result"] == "not_applicable"
    assert run["latest_classification"]["applicability"]["configured"] is True
    page = app_client.get(f"/incidents/{later_id}").text
    assert "DORA applies instead" in page and "all three" not in page


def test_existing_runs_without_applicability_still_render(db_session):
    user, _, incident, run = _setup(db_session)
    run.applicability = None
    db_session.commit()
    assert db_session.scalars(select(AuditEvent)).first() is not None
    assert incident_service.latest_confirmed_run(incident).applicability is None


def test_settings_page_refuses_a_bank_without_dora(app_client):
    app_client.post("/login", data={"username": USERS["admin"][0], "password": PASSWORD})
    form = {"entity_type": "credit_institution", "regimes": ["gdpr"], "default_timezone": "Europe/Brussels"}
    resp = app_client.post("/settings", data=form, follow_redirects=False)
    assert resp.status_code == 422
    assert "keep DORA selected" in resp.text and "Nothing was saved" in resp.text


def test_override_has_nis2_evaluated_on_the_next_run(db_session):
    user, _, _, _ = _setup(db_session)
    _configure(
        db_session, entity_type="credit_institution", regimes=ALL, nis2_override_reason="National rule X"
    )
    incident = _new_incident(db_session, user, NIS2_FACTS)
    run = incident_service.run_classification(db_session, incident, user)
    assert run.results["nis2"]["result"] == "reportable"
    assert run.applicability["frameworks"]["nis2"]["reason"].endswith("National rule X")
