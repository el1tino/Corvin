"""A correction under DORA goes in the latest report, with everything that
one says, and the entity keeps its identification code from the first report
to the final one (the European supervisors' operational instructions of 16
September 2026, points 5 and 6). They are guidance, so Corvin warns and
refuses nothing.
"""

import pytest
from conftest import (
    DEMO_WEBHOOK_PAYLOAD,
    PASSWORD,
    USERS,
    bearer,
    classify_and_confirm,
    post_webhook,
    record_sent,
    send_draft,
)
from test_dora_form import LEI, SECOND, _config, _draft, _major
from test_duties import _agree
from test_phase0_baseline import hour

from app.models import AuditEvent
from app.services import approval_service, dora_form_service, draft_service
from app.services.dora_form_service import FORM, newer_report

NEW_LEI = "5493001KJTIIGC8Y1R12"
INITIAL, INTERMEDIATE, FINAL = "dora_initial", "dora_intermediate", "dora_final"


def _send(db, incident, stage, user, at, *, checked=True):
    draft = record_sent(db, _draft(db, incident, stage, user), user, submitted_at=hour(at))
    if checked:
        _agree(db, incident)
    db.refresh(incident)
    return draft


@pytest.fixture()
def two_sent(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    first = _send(db_session, incident, INITIAL, user, 3)
    assert newer_report(incident, first) is None
    FORM.save(db_session, incident, SECOND, actor=user)
    return user, incident, first, _send(db_session, incident, INTERMEDIATE, user, 24)


# --- which report to correct ----------------------------------------------------------


def test_the_latest_report_is_the_one_to_correct(db_session, two_sent):
    user, incident, first, second = two_sent
    assert newer_report(incident, first) is second and newer_report(incident, second) is None
    # Its correction holds all that it said, and is the latest once it is sent.
    correction = draft_service.start_correction(db_session, second, actor=user)
    assert correction.content == second.content and newer_report(incident, first) is second
    record_sent(db_session, correction, user, submitted_at=hour(30))
    db_session.refresh(incident)
    assert newer_report(incident, second) is correction and newer_report(incident, first) is correction


def test_what_is_not_a_sent_dora_report_does_not_count(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    first = _send(db_session, incident, INITIAL, user, 3)
    notice = _send(db_session, incident, "dora_delay", user, 20)
    unsent = _draft(db_session, incident, INTERMEDIATE, user)
    db_session.refresh(incident)
    assert [newer_report(incident, d) for d in (first, notice, unsent)] == [None, None, None]


def test_a_report_a_second_person_disputed_does_not_count(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    first = _send(db_session, incident, INITIAL, user, 3)
    second = _send(db_session, incident, INTERMEDIATE, user, 24, checked=False)
    assert newer_report(incident, first) is second
    monkeypatch.setattr(
        approval_service, "submission_state", lambda _, d: "rejected" if d is second else "approved"
    )
    assert newer_report(incident, first) is None


def test_a_report_the_authority_rejected_is_corrected_itself(db_session, two_sent):
    """Its deadline is due again until then, whatever was sent after it."""
    user, incident, first, second = two_sent
    draft_service.record_authority_answer(
        db_session, first, outcome="rejected", actor=user, note="The wrong file was attached."
    )
    assert newer_report(incident, first) is None
    correction = draft_service.start_correction(db_session, first, actor=user)
    record_sent(db_session, correction, user, submitted_at=hour(30))
    db_session.refresh(incident)
    assert newer_report(incident, first) is correction


def test_going_on_with_an_older_report_is_on_the_record(db_session, two_sent):
    user, incident, first, second = two_sent
    for draft in (first, second):
        draft_service.start_correction(db_session, draft, actor=user)
    older, latest = (
        db_session.query(AuditEvent)
        .filter_by(event_type="draft.correction_started")
        .order_by(AuditEvent.seq)
        .all()
    )
    assert older.payload["source_draft_id"] == first.id and older.payload["newer_report_id"] == second.id
    assert older.summary.endswith(", although dora_intermediate v1 was sent later")
    assert older.actor_id == user.id
    assert "newer_report_id" not in latest.payload and "although" not in latest.summary


# --- the identification code ------------------------------------------------------------


def test_a_new_lei_is_pointed_out_before_the_next_report(db_session, two_sent):
    user, incident, first, _ = two_sent
    config = _config(db_session)
    assert dora_form_service.changed_lei(incident, config) is None
    config.dora_lei = NEW_LEI
    db_session.commit()
    assert dora_form_service.changed_lei(incident, config) == LEI
    # Nothing is left to send after the final report.
    _send(db_session, incident, FINAL, user, 48)
    assert dora_form_service.changed_lei(incident, config) is None


def test_the_code_to_keep_is_the_one_in_the_first_report(db_session, monkeypatch):
    """A later report with the new code does not make that code right."""
    user, incident = _major(db_session, monkeypatch)
    first = _send(db_session, incident, INITIAL, user, 3)
    config = _config(db_session)
    config.dora_lei = NEW_LEI
    db_session.commit()
    FORM.save(db_session, incident, SECOND, actor=user)
    second = _send(db_session, incident, INTERMEDIATE, user, 24)
    assert LEI in first.content and NEW_LEI in second.content
    assert dora_form_service.changed_lei(incident, config) == LEI
    config.dora_lei = LEI
    assert dora_form_service.changed_lei(incident, config) is None


def test_a_rejected_first_report_sets_no_code(db_session, monkeypatch):
    """It may have been rejected for that very code."""
    user, incident = _major(db_session, monkeypatch)
    first = _send(db_session, incident, INITIAL, user, 3)
    config = _config(db_session)
    config.dora_lei = NEW_LEI
    db_session.commit()
    draft_service.record_authority_answer(
        db_session, first, outcome="rejected", actor=user, note="The code is not ours."
    )
    assert dora_form_service.changed_lei(incident, config) is None
    FORM.save(db_session, incident, SECOND, actor=user)
    _send(db_session, incident, INTERMEDIATE, user, 24)
    assert dora_form_service.changed_lei(incident, config) is None  # both say the new one
    config.dora_lei = LEI
    assert dora_form_service.changed_lei(incident, config) == NEW_LEI


def test_nothing_is_said_of_a_code_that_cannot_be_compared(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    config = _config(db_session)
    config.dora_lei = NEW_LEI
    assert dora_form_service.changed_lei(incident, config) is None  # nothing sent
    draft = _draft(db_session, incident, INITIAL, user)
    draft_service.edit_draft(db_session, draft, content="# As typed in the portal", actor=user)
    record_sent(db_session, draft, user, submitted_at=hour(3))
    db_session.refresh(incident)
    assert dora_form_service.changed_lei(incident, config) is None


# --- the page and the API ---------------------------------------------------------------


def _sent_over_the_api(client, incident_id, stage, headers, law="dora"):
    url = f"/api/incidents/{incident_id}/drafts"
    draft = client.post(url, json={"framework": law, "stage": stage}, headers=headers).json()
    assert send_draft(client, incident_id, draft["id"], headers).status_code == 200
    return draft["id"]


def test_the_page_and_the_api_point_to_the_latest_report(app_client):
    compliance = bearer(app_client, "compliance")
    app_client.patch("/api/config", headers=bearer(app_client, "admin"), json={"dora_lei": LEI})
    incident_id = post_webhook(app_client, DEMO_WEBHOOK_PAYLOAD)["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    first = _sent_over_the_api(app_client, incident_id, INITIAL, compliance)
    second = _sent_over_the_api(app_client, incident_id, INTERMEDIATE, compliance)
    _sent_over_the_api(app_client, incident_id, "gdpr_article_33", compliance, law="gdpr")

    url = f"/api/incidents/{incident_id}/drafts"
    shown = app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()
    listed = {d["id"]: d for d in shown["drafts"]}
    assert listed[first]["newer_report_id"] == second and listed[second]["newer_report_id"] is None

    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    page = app_client.get(f"/incidents/{incident_id}").text
    card = {id_: page.split(f'id="draft-{id_}"')[1].split('id="draft-')[0] for id_ in (first, second)}
    assert f'href="#draft-{second}"' in card[first] and "Correct this older one anyway" in card[first]
    assert "older one" not in card[second] and "Start a correction" in card[second]
    assert "LEI" not in page.split('id="drafts"')[1].split('id="draft-')[0]

    app_client.patch("/api/config", headers=bearer(app_client, "admin"), json={"dora_lei": NEW_LEI})
    page = app_client.get(f"/incidents/{incident_id}").text
    drafts = page.split('id="drafts"')[1].split('id="draft-')[0]
    assert LEI in drafts and NEW_LEI in drafts

    # A warning only: the older one can still be corrected, and the answer says so.
    resp = app_client.post(f"{url}/{first}/correction", headers=compliance)
    assert resp.status_code == 201 and resp.json()["newer_report_id"] == second
    resp = app_client.post(f"{url}/{second}/correction", headers=compliance)
    assert resp.status_code == 201 and resp.json()["newer_report_id"] is None
