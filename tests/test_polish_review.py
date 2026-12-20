"""AI-polished text is checked against the deterministic draft, shown as a
diff, and must be accepted by a named person before it can be exported.
The person can instead discard the polish and keep the template text."""

import hashlib
import re
from dataclasses import dataclass

import pytest
from conftest import PASSWORD, USERS, bearer, classify_and_confirm, filled, post_webhook, record_sent
from sqlalchemy import select
from test_llm_fallbacks import CONTEXT
from test_services_db import _setup

from app.drafting.generator import DETERMINISTIC_MODEL_LABEL, generate_draft, render_deterministic
from app.drafting.llm_client import Completion
from app.models import AuditEvent
from app.services import draft_service

ORIGINAL_SENTENCE = (
    "This incident was classified as a DORA major ICT-related incident on the following basis:"
)
POLISHED_SENTENCE = (
    "The incident was classified as a major ICT-related incident under DORA on the following basis:"
)


@dataclass
class Rewriter:
    """A stand-in model that applies one text replacement."""

    old: str = ORIGINAL_SENTENCE
    new: str = POLISHED_SENTENCE
    model: str = "fake-polisher"

    def complete(self, *, system: str, user: str) -> Completion:
        return Completion(text=user.replace(self.old, self.new), served_by=self.model)


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


# --- generator ------------------------------------------------------------------


def test_polish_that_changes_a_field_line_is_rejected():
    client = Rewriter(old="- Clients affected: 12%", new="- Clients affected: 18%")
    result = generate_draft(stage="dora_initial", context=CONTEXT, llm_client=client)
    assert result.model_used == DETERMINISTIC_MODEL_LABEL and not result.polished
    assert "- Clients affected: 12%" in result.content
    assert "rejected" in result.llm_note and "field line" in result.llm_note


def test_polish_that_adds_a_name_to_prose_is_rejected():
    client = Rewriter(old="Something happened", new="Something happened at Contoso")
    result = generate_draft(stage="dora_initial", context=CONTEXT, llm_client=client)
    assert result.model_used == DETERMINISTIC_MODEL_LABEL
    assert "Contoso" not in result.content and "name" in result.llm_note


def test_accepted_polish_keeps_the_deterministic_text_for_review():
    result = generate_draft(stage="dora_initial", context=CONTEXT, llm_client=Rewriter())
    assert result.polished and result.model_used == "fake-polisher"
    assert result.deterministic_content == render_deterministic("dora_initial", CONTEXT)
    assert POLISHED_SENTENCE in result.content


# --- service layer ----------------------------------------------------------------


@pytest.fixture()
def polished(db_session, monkeypatch):
    monkeypatch.setattr(draft_service, "build_llm_client", lambda *a, **k: Rewriter())
    user, config, incident, run = _setup(db_session)
    draft = draft_service.generate_incident_draft(
        db_session, incident, run, config, framework="dora", stage="dora_initial", actor=user
    )
    return db_session, user, incident, run, draft


def events(db, event_type):
    return db.scalars(select(AuditEvent).where(AuditEvent.event_type == event_type)).all()


def test_polished_draft_waits_for_a_named_person(polished):
    db, user, incident, run, draft = polished
    assert draft.polish_review == "pending"
    assert ORIGINAL_SENTENCE in draft.deterministic_content and POLISHED_SENTENCE in draft.content
    with pytest.raises(draft_service.DraftNotAllowedError, match="accept"):
        draft_service.export_draft(db, draft, incident, run, fmt="pdf", actor=user)
    assert events(db, "draft.exported") == []


def test_accepting_the_polish_records_who_and_unlocks_export(polished):
    db, user, incident, run, draft = polished
    draft_service.accept_polish(db, draft, actor=user)
    assert draft.polish_review == "accepted"
    assert draft.polish_accepted_by_id == user.id and draft.polish_accepted_at is not None
    [event] = events(db, "draft.polish_accepted")
    assert event.actor_id == user.id
    assert event.payload["content_sha256"] == sha256(draft.content)
    assert event.payload["deterministic_sha256"] == sha256(draft.deterministic_content)
    assert draft_service.export_draft(db, draft, incident, run, fmt="pdf", actor=user)[:5] == b"%PDF-"


def test_discarding_the_polish_restores_the_template_text(polished):
    db, user, incident, run, draft = polished
    draft_service.discard_polish(db, draft, actor=user)
    assert draft.content == draft.deterministic_content and ORIGINAL_SENTENCE in draft.content
    assert draft.polish_review is None and draft.model_used == DETERMINISTIC_MODEL_LABEL
    assert events(db, "draft.polish_discarded")
    draft_service.export_draft(db, draft, incident, run, fmt="pdf", actor=user)


def test_nothing_to_accept_on_a_template_only_draft(db_session):
    user, config, incident, run = _setup(db_session)
    draft = draft_service.generate_incident_draft(
        db_session, incident, run, config, framework="dora", stage="dora_initial", actor=user
    )
    assert draft.polish_review is None
    with pytest.raises(draft_service.DraftNotAllowedError):
        draft_service.accept_polish(db_session, draft, actor=user)
    draft_service.export_draft(db_session, draft, incident, run, fmt="pdf", actor=user)


def test_diff_shows_what_the_model_changed(polished):
    _, _, _, _, draft = polished
    diff = draft_service.polish_diff(draft)
    assert ("-", ORIGINAL_SENTENCE) in diff and ("+", POLISHED_SENTENCE) in diff
    assert all(op in {" ", "-", "+"} for op, _ in diff)


def test_polished_text_waits_for_acceptance_before_approval(polished):
    db, user, _, _, draft = polished
    draft_service.edit_draft(db, draft, content=filled(draft.content), actor=user)
    with pytest.raises(draft_service.DraftNotAllowedError, match="AI-polished"):
        draft_service.approve_draft(db, draft, actor=user)


def test_a_correction_keeps_the_review_state(polished):
    db, user, incident, run, draft = polished
    draft_service.accept_polish(db, draft, actor=user)
    record_sent(db, draft, user)
    correction = draft_service.start_correction(db, draft, actor=user)
    assert correction.polish_review == "accepted"
    assert correction.deterministic_content == draft.deterministic_content


# --- API and dashboard ------------------------------------------------------------


def test_api_requires_acceptance_before_export(app_client, monkeypatch):
    monkeypatch.setattr(draft_service, "build_llm_client", lambda *a, **k: Rewriter())
    compliance = bearer(app_client, "compliance")
    incident_id = post_webhook(app_client)["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    base = f"/api/incidents/{incident_id}/drafts"
    draft = app_client.post(
        base, json={"framework": "dora", "stage": "dora_initial"}, headers=compliance
    ).json()
    assert draft["polish_review"] == "pending"
    assert any(line == ["+", POLISHED_SENTENCE] for line in draft["polish_diff"])

    assert app_client.post(f"{base}/{draft['id']}/export?fmt=pdf", headers=compliance).status_code == 409
    resp = app_client.post(f"{base}/{draft['id']}/accept-polish", headers=compliance)
    assert resp.status_code == 200, resp.text
    assert resp.json()["polish_review"] == "accepted"
    assert resp.json()["polish_accepted_by"] == "Cara Compliance (compliance)"
    assert app_client.post(f"{base}/{draft['id']}/export?fmt=pdf", headers=compliance).status_code == 200


def test_dashboard_shows_the_diff_and_the_accept_button(app_client, monkeypatch):
    monkeypatch.setattr(draft_service, "build_llm_client", lambda *a, **k: Rewriter())
    compliance = bearer(app_client, "compliance")
    incident_id = post_webhook(app_client)["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    url = f"/incidents/{incident_id}"
    app_client.post(f"{url}/drafts", data={"framework": "dora", "stage": "dora_initial"})

    page = app_client.get(url).text
    draft_id = re.search(r"/drafts/([0-9a-f-]+)/accept-polish", page).group(1)
    assert f'<span class="diff-del">- {ORIGINAL_SENTENCE}</span>' in page
    assert f'<span class="diff-add">+ {POLISHED_SENTENCE}</span>' in page
    assert "/discard-polish" in page
    assert f"/drafts/{draft_id}/export" not in page  # export hidden until someone accepts

    resp = app_client.post(f"{url}/drafts/{draft_id}/export", data={"fmt": "pdf"}, follow_redirects=False)
    assert resp.status_code == 303 and "err=" in resp.headers["location"]

    resp = app_client.post(f"{url}/drafts/{draft_id}/accept-polish", follow_redirects=False)
    assert "msg=" in resp.headers["location"]
    page = app_client.get(url).text
    assert "/accept-polish" not in page and "accepted by Cara Compliance" in page
    resp = app_client.post(f"{url}/drafts/{draft_id}/export", data={"fmt": "pdf"})
    assert resp.status_code == 200 and resp.content[:5] == b"%PDF-"
