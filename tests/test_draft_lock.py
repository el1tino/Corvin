"""A draft recorded as submitted is the record of what went to the
authority, so it can no longer be edited: a correction is a new draft
version. Every step that touches draft text (generate, edit, correction,
export, submit) records a SHA-256 of that text in the audit trail, and an
export also records a SHA-256 of the file handed out."""

import hashlib
import re

import pytest
from conftest import DEMO_WEBHOOK_PAYLOAD, PASSWORD, USERS, bearer, classify_and_confirm, post_webhook
from sqlalchemy import select
from test_services_db import _setup

from app.models import AuditEvent, DraftStatus
from app.services import draft_service


def sha256(data: str | bytes) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def events(db, event_type):
    return db.scalars(
        select(AuditEvent).where(AuditEvent.event_type == event_type).order_by(AuditEvent.seq)
    ).all()


@pytest.fixture()
def submitted(db_session):
    user, config, incident, run = _setup(db_session)
    draft = draft_service.generate_incident_draft(
        db_session, incident, run, config, framework="dora", stage="dora_initial", actor=user
    )
    draft_service.edit_draft(db_session, draft, content="# Initial notification\n\nAs sent.", actor=user)
    draft_service.mark_draft_submitted(db_session, draft, actor=user)
    return db_session, user, incident, run, draft


# --- service layer ----------------------------------------------------------------


def test_submitted_draft_cannot_be_edited(submitted):
    db, user, _, _, draft = submitted
    edits_before = len(events(db, "draft.edited"))
    with pytest.raises(draft_service.DraftLockedError):
        draft_service.edit_draft(db, draft, content="Changed after submission", actor=user)
    db.refresh(draft)
    assert draft.content == "# Initial notification\n\nAs sent."
    assert draft.status is DraftStatus.SUBMITTED
    assert len(events(db, "draft.edited")) == edits_before


def test_correction_is_a_new_version_and_leaves_the_submitted_one_alone(submitted):
    db, user, incident, _, draft = submitted
    correction = draft_service.start_correction(db, draft, actor=user)
    assert correction.id != draft.id
    assert correction.stage == draft.stage and correction.version == draft.version + 1
    assert correction.content == draft.content and correction.status is DraftStatus.EDITED
    assert correction.submitted_at is None

    draft_service.edit_draft(db, correction, content="# Corrected", actor=user)
    db.refresh(draft)
    assert draft.content == "# Initial notification\n\nAs sent." and draft.status is DraftStatus.SUBMITTED

    [event] = events(db, "draft.correction_started")
    assert event.payload["source_draft_id"] == draft.id
    assert event.payload["draft_id"] == correction.id
    assert event.payload["content_sha256"] == sha256(draft.content)


def test_only_a_submitted_draft_needs_a_correction(db_session):
    user, config, incident, run = _setup(db_session)
    draft = draft_service.generate_incident_draft(
        db_session, incident, run, config, framework="dora", stage="dora_initial", actor=user
    )
    with pytest.raises(draft_service.DraftNotAllowedError):
        draft_service.start_correction(db_session, draft, actor=user)


def test_editing_an_exported_draft_sets_it_back_to_edited(db_session):
    user, config, incident, run = _setup(db_session)
    draft = draft_service.generate_incident_draft(
        db_session, incident, run, config, framework="dora", stage="dora_initial", actor=user
    )
    draft_service.export_draft(db_session, draft, incident, run, fmt="pdf", actor=user)
    assert draft.status is DraftStatus.EXPORTED
    draft_service.edit_draft(db_session, draft, content="# Changed after export", actor=user)
    assert draft.status is DraftStatus.EDITED


def test_every_step_records_a_hash_of_the_text(db_session):
    user, config, incident, run = _setup(db_session)
    draft = draft_service.generate_incident_draft(
        db_session, incident, run, config, framework="dora", stage="dora_initial", actor=user
    )
    [generated] = events(db_session, "draft.generated")
    assert generated.payload["content_sha256"] == sha256(draft.content)

    draft_service.edit_draft(db_session, draft, content="# Edited", actor=user)
    [edited] = events(db_session, "draft.edited")
    assert edited.payload["content_sha256"] == sha256("# Edited")
    assert edited.payload["previous_content_sha256"] == generated.payload["content_sha256"]

    data = draft_service.export_draft(db_session, draft, incident, run, fmt="docx", actor=user)
    [exported] = events(db_session, "draft.exported")
    assert exported.payload["content_sha256"] == sha256("# Edited")
    assert exported.payload["file_sha256"] == sha256(data)

    draft_service.mark_draft_submitted(db_session, draft, actor=user)
    [sent] = events(db_session, "draft.submitted")
    assert sent.payload["content_sha256"] == sha256("# Edited")


# --- API and dashboard ------------------------------------------------------------


def _submitted_via_api(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id = post_webhook(app_client, DEMO_WEBHOOK_PAYLOAD)["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    base = f"/api/incidents/{incident_id}/drafts"
    draft = app_client.post(
        base, json={"framework": "dora", "stage": "dora_initial"}, headers=compliance
    ).json()
    resp = app_client.post(f"{base}/{draft['id']}/submitted", headers=compliance)
    assert resp.status_code == 200, resp.text
    return compliance, incident_id, base, draft


def test_api_refuses_to_edit_a_submitted_draft(app_client):
    compliance, _, base, draft = _submitted_via_api(app_client)
    resp = app_client.patch(f"{base}/{draft['id']}", json={"content": "rewritten"}, headers=compliance)
    assert resp.status_code == 409
    assert "correction" in resp.json()["detail"].lower()

    resp = app_client.post(f"{base}/{draft['id']}/correction", headers=compliance)
    assert resp.status_code == 201, resp.text
    correction = resp.json()
    assert correction["version"] == draft["version"] + 1 and correction["status"] == "edited"
    resp = app_client.patch(f"{base}/{correction['id']}", json={"content": "corrected"}, headers=compliance)
    assert resp.status_code == 200


def test_dashboard_hides_the_edit_form_for_a_submitted_draft(app_client):
    _, incident_id, _, draft = _submitted_via_api(app_client)
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    page = app_client.get(f"/incidents/{incident_id}").text
    assert f"/drafts/{draft['id']}/edit" not in page
    assert f"/drafts/{draft['id']}/correction" in page

    resp = app_client.post(
        f"/incidents/{incident_id}/drafts/{draft['id']}/edit", data={"content": "x"}, follow_redirects=False
    )
    assert resp.status_code == 303 and "err=" in resp.headers["location"]

    resp = app_client.post(
        f"/incidents/{incident_id}/drafts/{draft['id']}/correction", follow_redirects=False
    )
    assert "msg=" in resp.headers["location"]
    page = app_client.get(f"/incidents/{incident_id}").text
    new_id = re.findall(r"/drafts/([0-9a-f-]+)/edit", page)
    assert new_id and draft["id"] not in new_id
