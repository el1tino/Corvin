"""AI rewording of drafts was removed on 22 December 2026. Nothing in Corvin
calls an AI any more, and drafts made while it existed stay as they were
recorded: text a person accepted keeps that person's name, and text nobody
accepted can still not be approved or exported."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from conftest import bearer, classify_and_confirm, filled, post_webhook
from test_dashboard_pages import login
from test_services_db import _setup

from app.config import Settings, get_settings
from app.models import Draft, DraftStage, DraftStatus
from app.services import draft_service

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE_TEXT = "# DORA initial notification\n\nSystems went down at noon.\n"
AI_TEXT = "# DORA initial notification\n\nAt noon, the systems became unavailable.\n"


def _old_draft(db, incident_id: str, user, review: str) -> Draft:
    draft = Draft(
        incident_id=incident_id,
        framework="dora",
        stage=DraftStage.DORA_INITIAL,
        version=1,
        content=AI_TEXT,
        placeholders=[],
        prompt="You are polishing",
        model_used="claude-opus-5-5",
        status=DraftStatus.GENERATED,
        created_by_id=user.id,
        deterministic_content=TEMPLATE_TEXT,
        polish_review=review,
        polish_accepted_by_id=user.id if review == "accepted" else None,
        polish_accepted_at=datetime(2026, 12, 18, 9, 0, tzinfo=UTC) if review == "accepted" else None,
    )
    db.add(draft)
    db.commit()
    return draft


def test_no_ai_package_setting_or_code_is_left(app_client, monkeypatch):
    packages = (ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
    assert "anthropic" not in packages and "google-auth" not in packages
    assert "llm" not in (ROOT / ".env.example").read_text(encoding="utf-8").lower()
    for path in (ROOT / "app").rglob("*.py"):
        assert "import anthropic" not in path.read_text(encoding="utf-8"), path

    # An old .env that still sets them loads, and they reach no setting.
    old = {"ANTHROPIC_API_KEY": "sk-test", "LLM_PROVIDER": "vertex", "ALLOW_NON_EU_LLM": "true"}
    for name, value in old.items():
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()
    assert not {f for f in Settings.model_fields if "llm" in f or "anthropic" in f or "vertex" in f}
    assert "sk-test" not in repr(get_settings())

    login(app_client, "admin")
    page = app_client.get("/settings").text
    assert "LLM" not in page and "olish" not in page
    config = app_client.get("/api/config", headers=bearer(app_client, "admin")).json()
    assert not {key for key in config if "llm" in key}


def test_unaccepted_ai_text_can_not_be_approved_or_exported(db_session):
    user, _config, incident, run = _setup(db_session)
    draft = _old_draft(db_session, incident.id, user, "pending")
    with pytest.raises(draft_service.DraftNotAllowedError, match="Generate a new version"):
        draft_service.approve_draft(db_session, draft, actor=user)
    with pytest.raises(draft_service.DraftNotAllowedError, match="Generate a new version"):
        draft_service.export_draft(db_session, draft, incident, run, fmt="pdf", actor=user)
    # Editing it does not make it accepted either.
    draft_service.edit_draft(db_session, draft, content=AI_TEXT + "More.\n", actor=user)
    with pytest.raises(draft_service.DraftNotAllowedError, match="Generate a new version"):
        draft_service.approve_draft(db_session, draft, actor=user)
    assert draft.deterministic_content == TEMPLATE_TEXT  # nothing recorded is thrown away


def test_a_new_version_is_the_way_on(db_session):
    user, config, incident, run = _setup(db_session)
    _old_draft(db_session, incident.id, user, "pending")
    new = draft_service.generate_incident_draft(
        db_session, incident, run, config, framework="dora", stage="dora_initial", actor=user
    )
    assert new.version == 2 and new.polish_review is None
    draft_service.edit_draft(db_session, new, content=filled(new.content), actor=user)
    draft_service.approve_draft(db_session, new, actor=user)
    assert draft_service.export_draft(db_session, new, incident, run, fmt="pdf", actor=user)


def test_accepted_ai_text_works_as_before_and_a_correction_keeps_who_accepted_it(db_session):
    user, _config, incident, run = _setup(db_session)
    draft = _old_draft(db_session, incident.id, user, "accepted")
    draft_service.approve_draft(db_session, draft, actor=user)
    assert draft_service.export_draft(db_session, draft, incident, run, fmt="pdf", actor=user)
    draft_service.mark_draft_submitted(db_session, draft, actor=user, authority_reference="R-1")
    correction = draft_service.start_correction(db_session, draft, actor=user)
    assert correction.polish_review == "accepted" and correction.polish_accepted_by_id == user.id


@pytest.mark.parametrize("review", ["pending", "accepted"])
def test_the_page_says_what_an_old_draft_is(app_client, review):
    from app.database import get_session_factory
    from app.models import User

    login(app_client, "compliance")
    compliance = bearer(app_client, "compliance")
    incident = post_webhook(app_client)
    classify_and_confirm(app_client, incident["id"], compliance)
    db = get_session_factory()()
    try:
        user = db.query(User).filter_by(email="compliance@example.com").one()
        draft_id = _old_draft(db, incident["id"], user, review).id
        who = user.full_name
    finally:
        db.close()

    page = app_client.get(f"/incidents/{incident['id']}").text
    card = page.split(f'id="draft-{draft_id}"')[1]  # the incident's only draft
    export = f"/incidents/{incident['id']}/drafts/{draft_id}/export"
    if review == "pending":
        assert "Nobody accepted" in card and "Generate a new version" in card
        assert export not in card
    else:
        assert "AI-reworded text accepted by" in card and who in card and export in card
    for action in ("accept-polish", "discard-polish"):
        assert action not in card
        assert (
            app_client.post(
                f"/api/incidents/{incident['id']}/drafts/{draft_id}/{action}", headers=compliance
            ).status_code
            == 404
        )
