"""Brief item H1: a recorded submission is evidence.

A draft goes drafted -> approved -> sent -> accepted or rejected by the
authority. Recording it as sent needs an approved text with no
placeholders and the hash of the exact file that was sent; it records the
time the authority shows, and its reference or receipt. A back-dated time
without a reference or receipt is still recorded, marked unverified. The
follow-up clocks run from the time the authority shows.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import unquote

import pytest
from conftest import (
    DEMO_WEBHOOK_PAYLOAD,
    PASSWORD,
    SENT_FILE_SHA256,
    USERS,
    bearer,
    classify_and_confirm,
    filled,
    post_webhook,
    ready_to_send,
    record_sent,
    send_draft,
)
from sqlalchemy import select
from test_phase0_baseline import MAJOR, _classify_and_confirm_at, _world, hour

from app.audit.service import verify_full_trail
from app.models import AuditEvent, CustomerConfig, DraftStatus
from app.models.customer_config import SINGLETON_ID
from app.services import clock_service, draft_service


def _draft(client, headers, stage="dora_initial") -> tuple[str, dict]:
    # A new alert each time: a repeat delivery returns the same incident.
    incident_id = post_webhook(client, {**DEMO_WEBHOOK_PAYLOAD, "source_reference": uuid.uuid4().hex})["id"]
    classify_and_confirm(client, incident_id, headers)
    resp = client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": stage.split("_")[0], "stage": stage},
        headers=headers,
    )
    assert resp.status_code == 201, resp.text
    return incident_id, resp.json()


def _base(incident_id: str, draft: dict) -> str:
    return f"/api/incidents/{incident_id}/drafts/{draft['id']}"


def _now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


# --- approval -------------------------------------------------------------------


def test_a_draft_with_placeholders_cannot_be_approved(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    assert draft["placeholders"]
    resp = app_client.post(f"{_base(incident_id, draft)}/approve", headers=compliance)
    assert resp.status_code == 409 and "placeholder" in resp.json()["detail"]


def test_one_compliance_user_approves_the_final_text(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    approved = ready_to_send(app_client, incident_id, draft["id"], compliance)
    assert approved["status"] == "approved" and approved["lifecycle"] == "approved"
    assert approved["approved_by"] == "Cara Compliance (compliance)" and approved["approved_at"]
    analyst = bearer(app_client, "analyst")
    other = _draft(app_client, compliance, "gdpr_article_33")
    assert app_client.post(f"{_base(*other)}/approve", headers=analyst).status_code == 403


def test_editing_an_approved_draft_withdraws_the_approval(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    approved = ready_to_send(app_client, incident_id, draft["id"], compliance)
    resp = app_client.patch(
        _base(incident_id, draft),
        json={"content": approved["content"] + "\nOne more line."},
        headers=compliance,
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "edited" and resp.json()["approved_at"] is None
    sent = app_client.post(
        f"{_base(incident_id, draft)}/submitted",
        json={"sent_file_sha256": SENT_FILE_SHA256},
        headers=compliance,
    )
    assert sent.status_code == 409 and "approve" in sent.json()["detail"].lower()


def test_exporting_an_approved_draft_keeps_it_approved(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    ready_to_send(app_client, incident_id, draft["id"], compliance)
    assert (
        app_client.post(f"{_base(incident_id, draft)}/export?fmt=pdf", headers=compliance).status_code == 200
    )
    drafts = app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()["drafts"]
    assert drafts[0]["status"] == "approved" and drafts[0]["exported_at"]


# --- recording the submission ---------------------------------------------------------


def test_recording_needs_an_approved_draft(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    base = _base(incident_id, draft)
    assert (
        app_client.patch(base, json={"content": filled(draft["content"])}, headers=compliance).status_code
        == 200
    )
    resp = app_client.post(
        f"{base}/submitted", json={"sent_file_sha256": SENT_FILE_SHA256}, headers=compliance
    )
    assert resp.status_code == 409 and "approve" in resp.json()["detail"].lower()


def test_recording_needs_the_hash_of_the_sent_file(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    ready_to_send(app_client, incident_id, draft["id"], compliance)
    resp = app_client.post(f"{_base(incident_id, draft)}/submitted", headers=compliance)
    assert resp.status_code == 409 and "export" in resp.json()["detail"].lower()
    bad = app_client.post(
        f"{_base(incident_id, draft)}/submitted", json={"sent_file_sha256": "not-a-hash"}, headers=compliance
    )
    assert bad.status_code == 422


def test_without_a_hash_the_latest_export_is_the_sent_file(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    ready_to_send(app_client, incident_id, draft["id"], compliance)
    exported = app_client.post(f"{_base(incident_id, draft)}/export?fmt=pdf", headers=compliance)
    resp = app_client.post(
        f"{_base(incident_id, draft)}/submitted",
        json={"authority_reference": "FIN-FSA-2026-0001"},
        headers=compliance,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["sent_file_sha256"] == hashlib.sha256(exported.content).hexdigest()
    assert body["sent_file_name"].endswith("-dora_initial-v1.pdf")
    assert body["status"] == "submitted" and body["lifecycle"] == "sent"
    assert body["submission_verified"] is True and body["authority_reference"] == "FIN-FSA-2026-0001"


def test_a_file_cannot_have_been_sent_before_it_was_exported(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    ready_to_send(app_client, incident_id, draft["id"], compliance)
    app_client.post(f"{_base(incident_id, draft)}/export?fmt=pdf", headers=compliance)
    resp = app_client.post(
        f"{_base(incident_id, draft)}/submitted",
        json={"submitted_at": (_now() - timedelta(hours=2)).isoformat(), "authority_reference": "R-1"},
        headers=compliance,
    )
    assert resp.status_code == 409 and "exported" in resp.json()["detail"]


def test_the_record_keeps_the_authoritys_time_not_the_click_time(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    shown = _now() - timedelta(minutes=40)
    resp = send_draft(
        app_client,
        incident_id,
        draft["id"],
        compliance,
        submitted_at=shown.isoformat(),
        authority_reference="R-7",
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert datetime.fromisoformat(body["submitted_at"]) == shown
    assert datetime.fromisoformat(body["submission_recorded_at"]) > shown
    assert body["sent_file_sha256"] == SENT_FILE_SHA256 and body["sent_file_name"] is None
    assert body["submission_verified"] is True


def test_a_back_dated_time_without_evidence_is_recorded_as_unverified(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    resp = send_draft(
        app_client,
        incident_id,
        draft["id"],
        compliance,
        submitted_at=(_now() - timedelta(hours=3)).isoformat(),
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["submission_verified"] is False
    check = next(
        a
        for a in app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()["approvals"]
        if a["kind"] == "submission"
    )
    assert "unverified" in check["summary"]


def test_a_receipt_is_evidence_too(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    receipt = hashlib.sha256(b"portal receipt").hexdigest()
    resp = send_draft(
        app_client,
        incident_id,
        draft["id"],
        compliance,
        submitted_at=(_now() - timedelta(hours=3)).isoformat(),
        receipt_sha256=receipt,
    )
    assert resp.status_code == 200 and resp.json()["submission_verified"] is True
    assert resp.json()["receipt_sha256"] == receipt


def test_a_time_in_the_future_is_refused(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    resp = send_draft(
        app_client,
        incident_id,
        draft["id"],
        compliance,
        submitted_at=(_now() + timedelta(hours=1)).isoformat(),
    )
    assert resp.status_code == 409 and "future" in resp.json()["detail"]


def test_where_the_authority_gives_no_reference_a_prompt_record_is_verified(app_client):
    admin = bearer(app_client, "admin")
    config = app_client.get("/api/config", headers=admin).json()
    assert config["dora_reference_optional"] is False
    keep = {k: v for k, v in config.items() if k in _CONFIG_INPUT}
    resp = app_client.put("/api/config", json={**keep, "dora_reference_optional": True}, headers=admin)
    assert resp.status_code == 200, resp.text

    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    prompt = send_draft(app_client, incident_id, draft["id"], compliance)
    assert prompt.status_code == 200 and prompt.json()["submission_verified"] is True

    incident_id, draft = _draft(app_client, compliance, "gdpr_article_33")
    late = send_draft(
        app_client,
        incident_id,
        draft["id"],
        compliance,
        submitted_at=(_now() - timedelta(hours=3)).isoformat(),
    )
    assert late.status_code == 200 and late.json()["submission_verified"] is False


_CONFIG_INPUT = {
    "entity_name",
    "member_state",
    "default_timezone",
    "dora_authority_name",
    "dora_authority_contact",
    "nis2_csirt_or_authority_name",
    "nis2_csirt_or_authority_contact",
    "gdpr_supervisory_authority_name",
    "gdpr_supervisory_authority_contact",
    "allow_non_eu_llm",
    "entity_type",
    "regimes",
    "nis2_override_reason",
    "nis2_identified_entity",
}


def test_follow_up_clocks_run_from_the_authoritys_time(db_session, monkeypatch):
    user, incident = _world(db_session, MAJOR)
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(1))
    config = db_session.get(CustomerConfig, SINGLETON_ID)
    draft = draft_service.generate_incident_draft(
        db_session, incident, run, config, framework="dora", stage="dora_initial", actor=user
    )
    record_sent(db_session, draft, user, submitted_at=hour(4), authority_reference="R-9")
    db_session.refresh(incident)
    intermediate = next(
        d
        for d in clock_service.compute_incident_clocks(incident, run)["dora"].deadlines
        if d.label == "Intermediate report"
    )
    assert not intermediate.provisional and intermediate.due_at == hour(4) + timedelta(hours=72)
    assert draft.submission_recorded_at > hour(4) and draft.submission_verified
    assert verify_full_trail(db_session).ok


# --- the authority's answer ---------------------------------------------------------------


def _sent(client, headers, **body) -> tuple[str, dict]:
    incident_id, draft = _draft(client, headers)
    resp = send_draft(client, incident_id, draft["id"], headers, **body)
    assert resp.status_code == 200, resp.text
    return incident_id, resp.json()


def test_an_acceptance_with_a_reference_verifies_the_record(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _sent(app_client, compliance, submitted_at=(_now() - timedelta(hours=3)).isoformat())
    assert draft["submission_verified"] is False
    resp = app_client.post(
        f"{_base(incident_id, draft)}/authority-answer",
        json={"outcome": "accepted", "authority_reference": "FIN-FSA-2026-0042"},
        headers=compliance,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "accepted" and body["lifecycle"] == "accepted"
    assert body["submission_verified"] is True and body["authority_reference"] == "FIN-FSA-2026-0042"
    assert body["authority_answered_at"]
    again = app_client.post(
        f"{_base(incident_id, draft)}/authority-answer",
        json={"outcome": "rejected", "note": "x" * 30},
        headers=compliance,
    )
    assert again.status_code == 409


def test_a_rejection_needs_a_note_and_reopens_the_milestone(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _sent(app_client, compliance, authority_reference="R-1")
    base = _base(incident_id, draft)
    admin = bearer(app_client, "admin")
    for check in app_client.get(f"/api/incidents/{incident_id}", headers=admin).json()["approvals"]:
        if check["status"] == "pending":
            assert (
                app_client.post(f"/api/approvals/{check['id']}/approve", json={}, headers=admin).status_code
                == 200
            )
    compliance = bearer(app_client, "compliance")

    def initial():
        clocks = app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()["clocks"]
        return next(
            d for d in clocks["frameworks"]["dora"]["deadlines"] if d["label"] == "Initial notification"
        )

    def intermediate():
        clocks = app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()["clocks"]
        return next(
            d for d in clocks["frameworks"]["dora"]["deadlines"] if d["label"] == "Intermediate report"
        )

    assert initial()["met"]
    anchored = intermediate()
    assert not anchored["provisional"]

    short = app_client.post(f"{base}/authority-answer", json={"outcome": "rejected"}, headers=compliance)
    assert short.status_code == 422
    resp = app_client.post(
        f"{base}/authority-answer",
        json={"outcome": "rejected", "note": "The portal says field 3.2 is missing; resend."},
        headers=compliance,
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["lifecycle"] == "rejected"
    assert resp.json()["authority_note"].startswith("The portal says")
    # The initial notification is due again; the follow-up clock keeps its anchor.
    assert not initial()["met"]
    assert intermediate()["due_at"] == anchored["due_at"]
    correction = app_client.post(f"{base}/correction", headers=compliance)
    assert correction.status_code == 201


def test_an_answer_needs_a_sent_draft(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    resp = app_client.post(
        f"{_base(incident_id, draft)}/authority-answer", json={"outcome": "accepted"}, headers=compliance
    )
    assert resp.status_code == 409
    analyst = bearer(app_client, "analyst")
    refused = app_client.post(
        f"{_base(incident_id, draft)}/authority-answer", json={"outcome": "accepted"}, headers=analyst
    )
    assert refused.status_code == 403


# --- service level ---------------------------------------------------------------------


def test_service_refuses_a_draft_that_is_not_ready(db_session, monkeypatch):
    user, incident = _world(db_session, MAJOR)
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(1))
    config = db_session.get(CustomerConfig, SINGLETON_ID)
    draft = draft_service.generate_incident_draft(
        db_session, incident, run, config, framework="dora", stage="dora_initial", actor=user
    )
    with pytest.raises(draft_service.DraftNotAllowedError, match="placeholder"):
        draft_service.mark_draft_submitted(db_session, draft, actor=user, sent_file_sha256=SENT_FILE_SHA256)
    sent = record_sent(db_session, draft, user)
    assert sent.status is DraftStatus.SUBMITTED
    with pytest.raises(draft_service.DraftNotAllowedError, match="already"):
        draft_service.approve_draft(db_session, draft, actor=user)
    with pytest.raises(draft_service.DraftNotAllowedError, match="already"):
        record_sent(db_session, draft, user)


# --- the page -------------------------------------------------------------------------------


def _page_login(client, role="compliance"):
    resp = client.post(
        "/login", data={"username": USERS[role][0], "password": PASSWORD}, follow_redirects=False
    )
    assert resp.status_code == 303


def test_the_page_approves_records_with_files_and_shows_unverified(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    base = _base(incident_id, draft)
    assert (
        app_client.patch(base, json={"content": filled(draft["content"])}, headers=compliance).status_code
        == 200
    )
    _page_login(app_client)
    page = f"/incidents/{incident_id}/drafts/{draft['id']}"

    assert "Approve the final text" in app_client.get(f"/incidents/{incident_id}").text
    resp = app_client.post(f"{page}/approve", follow_redirects=False)
    assert resp.status_code == 303 and "approved" in unquote(resp.headers["location"])
    assert app_client.post(f"{page}/export", data={"fmt": "pdf"}).status_code == 200
    html = app_client.get(f"/incidents/{incident_id}").text
    assert "Record as sent" in html and "PDF exported" in html

    sent_file = b"what we uploaded to the portal"
    shown = (_now() - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M")
    resp = app_client.post(
        f"{page}/submitted",
        data={"submitted_at": shown, "sent_file": "upload", "authority_reference": ""},
        files={"sent_upload": ("report.pdf", sent_file, "application/pdf")},
        follow_redirects=False,
    )
    assert resp.status_code == 303, resp.text
    assert "unverified" in unquote(resp.headers["location"])
    body = app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()["drafts"][0]
    assert body["sent_file_sha256"] == hashlib.sha256(sent_file).hexdigest()
    assert body["sent_file_name"] == "report.pdf" and body["submission_verified"] is False
    assert body["submitted_at"].startswith(shown)

    _page_login(app_client)
    html = app_client.get(f"/incidents/{incident_id}").text
    assert "Unverified" in html and "The authority's answer" in html
    resp = app_client.post(
        f"{page}/authority-answer",
        data={"outcome": "accepted", "authority_reference": "FIN-FSA-2026-0100"},
        files={"receipt_upload": ("receipt.pdf", b"receipt", "application/pdf")},
        follow_redirects=False,
    )
    assert resp.status_code == 303 and "accepted" in unquote(resp.headers["location"])
    body = app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()["drafts"][0]
    assert body["lifecycle"] == "accepted" and body["submission_verified"] is True
    assert body["receipt_sha256"] == hashlib.sha256(b"receipt").hexdigest()


def test_the_page_refuses_a_submission_without_a_file(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _draft(app_client, compliance)
    ready_to_send(app_client, incident_id, draft["id"], compliance)
    _page_login(app_client)
    resp = app_client.post(
        f"/incidents/{incident_id}/drafts/{draft['id']}/submitted",
        data={"submitted_at": "", "sent_file": "upload"},
        follow_redirects=False,
    )
    assert resp.status_code == 303 and "Nothing recorded" in unquote(resp.headers["location"])


def test_settings_page_saves_which_authorities_give_no_reference(app_client):
    _page_login(app_client, "admin")
    assert "does not always give a reference" in app_client.get("/settings").text
    form = {
        "entity_name": "Korppi Demo Bank",
        "default_timezone": "Europe/Helsinki",
        "gdpr_reference_optional": "true",
    }
    assert app_client.post("/settings", data=form, follow_redirects=False).status_code == 303
    config = app_client.get("/api/config", headers=bearer(app_client, "admin")).json()
    assert config["gdpr_reference_optional"] is True and config["dora_reference_optional"] is False


def test_service_checks_hashes_and_the_reference_length(db_session, monkeypatch):
    user, incident = _world(db_session, MAJOR)
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(1))
    config = db_session.get(CustomerConfig, SINGLETON_ID)
    draft = draft_service.generate_incident_draft(
        db_session, incident, run, config, framework="dora", stage="dora_initial", actor=user
    )
    draft_service.edit_draft(db_session, draft, content=filled(draft.content), actor=user)
    draft_service.approve_draft(db_session, draft, actor=user)
    with pytest.raises(draft_service.DraftNotAllowedError, match="hash of the file sent"):
        draft_service.mark_draft_submitted(db_session, draft, actor=user, sent_file_sha256="x" * 300)
    with pytest.raises(draft_service.DraftNotAllowedError, match="longer than 200"):
        draft_service.mark_draft_submitted(
            db_session, draft, actor=user, sent_file_sha256=SENT_FILE_SHA256, authority_reference="R" * 201
        )
    assert draft.submitted_at is None
    sent = record_sent(db_session, draft, user, authority_reference="R-1")
    with pytest.raises(draft_service.DraftNotAllowedError, match="hash of the receipt"):
        draft_service.record_authority_answer(
            db_session, sent, outcome="receipt", actor=user, receipt_sha256="nope"
        )
    answered = draft_service.record_authority_answer(
        db_session, sent, outcome="rejected", actor=user, note="Field 3.2 missing, the portal says."
    )
    assert answered.status is DraftStatus.REJECTED
    event = db_session.scalars(
        select(AuditEvent).where(AuditEvent.event_type == "draft.authority_answer")
    ).one()
    assert "Field 3.2" not in event.summary and event.payload["note"].startswith("Field 3.2")


def test_an_answer_needs_a_known_outcome_and_a_receipt_needs_evidence(app_client):
    compliance = bearer(app_client, "compliance")
    incident_id, draft = _sent(app_client, compliance)
    base = _base(incident_id, draft)
    empty = app_client.post(f"{base}/authority-answer", json={"outcome": "receipt"}, headers=compliance)
    assert empty.status_code == 422 and "reference or the receipt" in empty.json()["detail"]
    unknown = app_client.post(f"{base}/authority-answer", json={"outcome": "maybe"}, headers=compliance)
    assert unknown.status_code == 422
    receipt = app_client.post(
        f"{base}/authority-answer",
        json={"outcome": "receipt", "authority_reference": "R-77"},
        headers=compliance,
    )
    assert receipt.status_code == 200 and receipt.json()["lifecycle"] == "sent"
    assert receipt.json()["submission_verified"] is True and receipt.json()["authority_reference"] == "R-77"
    _page_login(app_client)
    resp = app_client.post(
        f"/incidents/{incident_id}/drafts/{draft['id']}/authority-answer",
        data={"outcome": "maybe"},
        follow_redirects=False,
    )
    assert "Choose the authority" in unquote(resp.headers["location"])
