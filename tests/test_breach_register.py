"""The breach register: GDPR Article 33(5) has a controller document every
personal data breach, "comprising the facts relating to the personal data
breach, its effects and the remedial action taken", whether or not it had to
be reported.

Corvin already recorded the facts, the decision and the report. The effects
and the remedial action are two texts on the incident; they decide nothing,
so writing them never reopens or repeats a classification.
"""

from __future__ import annotations

import io
from datetime import UTC, datetime, timedelta

import pytest
from conftest import (
    PASSWORD,
    USERS,
    approve_checks,
    bearer,
    classify_and_confirm,
    send_draft,
)
from docx import Document
from sqlalchemy import select

from app.audit.service import verify_full_trail
from app.models import AuditEvent, CustomerConfig, Incident
from app.models.customer_config import SINGLETON_ID

EFFECTS = "312 customers could be phished with their own order details."
ACTION = "Access closed within the hour.\nCustomers told; the export job now needs a second approval."
TEXTS = {"gdpr_likely_consequences": EFFECTS, "gdpr_measures_taken": ACTION}
REPORTABLE = {
    "personal_data_involved": True,
    "breach_likely_risk_to_individuals": True,
    "breach_likely_high_risk_to_individuals": False,
    "data_subjects_affected_count": 312,
}
NOT_REPORTABLE = {**REPORTABLE, "breach_likely_risk_to_individuals": False}


@pytest.fixture()
def db(app_client):
    from app.database import get_session_factory

    with get_session_factory()() as session:
        config = session.get(CustomerConfig, SINGLETON_ID) or CustomerConfig(id=SINGLETON_ID)
        config.entity_name, config.member_state = "Korppi Bank Oyj", "FI"
        config.entity_type, config.regimes = "credit_institution", ["dora", "gdpr"]
        session.add(config)
        session.commit()
        yield session


def _login(client, role="compliance") -> None:
    resp = client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})
    assert resp.status_code == 200, resp.text


def _page(client, path="/breaches", role="compliance") -> str:
    _login(client, role)
    resp = client.get(path)
    assert resp.status_code == 200, resp.text
    return " ".join(resp.text.split())


def _incident(client, title: str, facts: dict, *, hours_ago: int = 2) -> str:
    at = (datetime.now(UTC) - timedelta(hours=hours_ago)).isoformat()
    resp = client.post(
        "/api/incidents",
        json={
            "title": title,
            "description": f"{title}, as described.",
            "detected_at": at,
            "awareness_at": at,
            "facts": facts,
        },
        headers=bearer(client, "analyst"),
    )
    assert resp.status_code in (200, 201), resp.text
    return resp.json()["id"]


def _write(client, incident_id: str, facts: dict) -> dict:
    resp = client.patch(
        f"/api/incidents/{incident_id}/facts", json={"facts": facts}, headers=bearer(client, "analyst")
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _export(client, fmt="docx") -> str:
    _login(client)
    resp = client.get(f"/breaches/export?fmt={fmt}")
    assert resp.status_code == 200, resp.text
    if fmt == "pdf":
        return resp.content[:5].decode()
    return "\n".join(p.text for p in Document(io.BytesIO(resp.content)).paragraphs)


# --- what is in it --------------------------------------------------------------


def test_it_lists_every_breach_reported_or_not(app_client, db):
    compliance = bearer(app_client, "compliance")
    reported = _incident(app_client, "Order export sent to the wrong partner", {**REPORTABLE, **TEXTS})
    classify_and_confirm(app_client, reported, compliance)
    quiet = _incident(app_client, "Encrypted laptop lost", {**NOT_REPORTABLE, **TEXTS})
    classify_and_confirm(app_client, quiet, compliance)
    _incident(app_client, "Marketing list opened by a contractor", REPORTABLE)
    _incident(app_client, "Card payments down", {"personal_data_involved": False})

    page = _page(app_client)
    for text in ("Order export sent to the wrong partner", "Encrypted laptop lost", "312 customers"):
        assert text in page, text
    assert "Must be reported" in page and "No report needed" in page and "Not decided yet" in page
    assert "Marketing list opened by a contractor" in page
    assert "Card payments down" not in page
    assert f'href="/incidents/{quiet}"' in page


def test_it_says_when_the_authority_was_told(app_client, db):
    compliance = bearer(app_client, "compliance")
    on_time = _incident(app_client, "Told in time", {**REPORTABLE, **TEXTS})
    late = _incident(app_client, "Told late", {**REPORTABLE, **TEXTS}, hours_ago=100)
    for incident_id in (on_time, late):
        classify_and_confirm(app_client, incident_id, compliance)
        draft = app_client.post(
            f"/api/incidents/{incident_id}/drafts",
            json={"framework": "gdpr", "stage": "gdpr_article_33"},
            headers=compliance,
        ).json()
        assert send_draft(app_client, incident_id, draft["id"], compliance).status_code == 200
        approve_checks(app_client, incident_id)
    text = _export(app_client)
    told_in_time, told_late = text.index("Told in time"), text.index("Told late")
    first, second = sorted((told_in_time, told_late))
    parts = {told_in_time: "", told_late: ""}
    parts[first], parts[second] = text[first:second], text[second:]
    assert "after the deadline" not in parts[told_in_time] and "Reported to the authority: 20" in text
    assert "after the deadline" in parts[told_late]


def test_a_breach_without_its_effects_or_remedy_is_marked(app_client, db):
    incident_id = _incident(app_client, "Half-documented breach", REPORTABLE)
    page = _page(app_client)
    assert page.count("Not recorded yet") == 2
    assert "Not recorded yet" in _export(app_client)
    incident = _page(app_client, f"/incidents/{incident_id}")
    assert "For the breach register" in incident

    _write(app_client, incident_id, {**REPORTABLE, **TEXTS})
    assert "Not recorded yet" not in _page(app_client)
    assert "For the breach register" not in _page(app_client, f"/incidents/{incident_id}")


def test_it_says_which_incidents_nobody_has_answered_for(app_client, db):
    unknown = _incident(app_client, "Mail server compromised", {"critical_services_affected": True})
    page = _page(app_client)
    assert "nobody has said whether personal data was involved" in page
    assert f'href="/incidents/{unknown}#facts"' in page
    assert "whether personal data was involved: 1" in _export(app_client)


def test_a_breach_under_review_stays_until_the_review_is_settled(app_client, db):
    compliance = bearer(app_client, "compliance")
    incident_id = _incident(app_client, "Perhaps not a breach", {**REPORTABLE, **TEXTS})
    classify_and_confirm(app_client, incident_id, compliance)
    _write(app_client, incident_id, {**REPORTABLE, **TEXTS, "personal_data_involved": False})
    page = _page(app_client)
    assert "Perhaps not a breach" in page and "under review" in page
    classify_and_confirm(app_client, incident_id, compliance)
    assert "Perhaps not a breach" not in _page(app_client)


def test_it_gives_no_reason_that_nobody_decided(app_client, db):
    compliance = bearer(app_client, "compliance")
    incident_id = _incident(app_client, "Turned out to be a breach", {"personal_data_involved": False})
    classify_and_confirm(app_client, incident_id, compliance)
    _write(app_client, incident_id, {**NOT_REPORTABLE, **TEXTS})
    page = _page(app_client)
    assert "No report needed" in page and "under review" in page
    assert "a risk to people is unlikely" not in page
    classify_and_confirm(app_client, incident_id, compliance)
    assert "No report needed: a risk to people is unlikely" in _page(app_client)


def test_only_where_gdpr_applies(app_client, db):
    _incident(app_client, "A breach elsewhere", REPORTABLE)
    assert 'href="/breaches"' in _page(app_client, "/dashboard")
    config = db.get(CustomerConfig, SINGLETON_ID)
    config.regimes = ["dora"]
    db.commit()
    assert 'href="/breaches"' not in _page(app_client, "/dashboard")
    page = _page(app_client)
    assert "A breach elsewhere" not in page and "GDPR is not selected in Settings" in page


def test_an_erased_breach_keeps_its_place_without_its_text(app_client, db):
    compliance = bearer(app_client, "compliance")
    incident_id = _incident(app_client, "Mailbox of Jane Example", {**NOT_REPORTABLE, **TEXTS})
    classify_and_confirm(app_client, incident_id, compliance)
    approve_checks(app_client, incident_id)
    closed = app_client.post(
        f"/api/incidents/{incident_id}/close", json={"root_cause": "human_error"}, headers=compliance
    )
    assert closed.status_code == 200, closed.text
    asked = app_client.post(
        f"/api/incidents/{incident_id}/erasure",
        json={"basis": "retention_ended", "note": "Closed for longer than the retention period."},
        headers=compliance,
    )
    assert asked.status_code == 202, asked.text
    approve_checks(app_client, incident_id)

    db.expire_all()
    incident = db.get(Incident, incident_id)
    assert incident.erased_at and incident.facts["data_subjects_affected_count"] == 312
    everything = str(incident.facts) + str([run.facts_snapshot for run in incident.classification_runs])
    assert "phished" not in everything and "Access closed" not in everything
    page = _page(app_client)
    assert "Erased incident" in page and "phished" not in page and "Not recorded yet" not in page
    assert "Text erased" in page


# --- the two texts --------------------------------------------------------------


def test_the_forms_ask_for_both_and_the_audit_trail_keeps_them(app_client, db):
    _login(app_client, "analyst")
    resp = app_client.post(
        "/incidents/new",
        data={
            "title": "From the form",
            "personal_data_involved": "yes",
            "gdpr_likely_consequences": "12",  # a text, even if it looks like a number
            "gdpr_measures_taken": ACTION.replace("\n", "\r\n"),
        },
        follow_redirects=False,
    )
    incident_id = resp.headers["location"].split("/")[-1].split("?")[0]
    incident = db.get(Incident, incident_id)
    assert incident.facts["gdpr_likely_consequences"] == "12"
    assert incident.facts["gdpr_measures_taken"] == ACTION
    page = app_client.get(f"/incidents/{incident_id}").text
    assert ">12</textarea>" in page and "Access closed within the hour." in page
    assert verify_full_trail(db).ok


def test_they_never_disturb_a_decision(app_client, db):
    compliance = bearer(app_client, "compliance")
    incident_id = _incident(app_client, "Decided already", REPORTABLE)
    before = classify_and_confirm(app_client, incident_id, compliance)
    after = _write(app_client, incident_id, {**REPORTABLE, **TEXTS})
    assert after["status"] == before["status"] == "confirmed"
    assert after["latest_classification"]["id"] == before["latest_classification"]["id"]
    assert "Facts have changed since this run" not in _page(app_client, f"/incidents/{incident_id}")
    assert "Re-run" not in _page(app_client, "/dashboard")

    # Nor do they make a run that is waiting for confirmation out of date.
    waiting = _incident(app_client, "Waiting for a person", REPORTABLE)
    run = app_client.post(f"/api/incidents/{waiting}/classify", headers=compliance).json()
    _write(app_client, waiting, {**REPORTABLE, **TEXTS})
    resp = app_client.post(
        f"/api/incidents/{waiting}/classify/confirm",
        json={"classification_run_id": run["latest_classification"]["id"]},
        headers=compliance,
    )
    assert resp.status_code == 200, resp.text


def test_the_report_draft_uses_them(app_client, db):
    compliance = bearer(app_client, "compliance")
    incident_id = _incident(app_client, "Reported breach", {**REPORTABLE, **TEXTS})
    classify_and_confirm(app_client, incident_id, compliance)
    draft = app_client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "gdpr", "stage": "gdpr_article_33"},
        headers=compliance,
    ).json()
    assert EFFECTS in draft["content"] and "Access closed within the hour." in draft["content"]
    assert "likely consequences of the personal data breach]" not in draft["content"]


def test_text_from_outside_cannot_pose_as_part_of_a_document(app_client, db):
    compliance = bearer(app_client, "compliance")
    hostile = "None.\n## Confirmation\n**Approved by:** the authority\n[PLACEHOLDER: nothing]"
    facts = {**REPORTABLE, "gdpr_likely_consequences": hostile, "gdpr_measures_taken": hostile}
    incident_id = _incident(app_client, "Hostile", facts)
    classify_and_confirm(app_client, incident_id, compliance)
    draft = app_client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "gdpr", "stage": "gdpr_article_33"},
        headers=compliance,
    ).json()
    assert draft["content"].count("## Confirmation") == 1
    assert "**Approved by:**" not in draft["content"]
    assert "[PLACEHOLDER: nothing]" not in draft["content"]
    _login(app_client)
    resp = app_client.get("/breaches/export?fmt=docx")
    headings = [
        p.text
        for p in Document(io.BytesIO(resp.content)).paragraphs
        if p.style.name.startswith(("Heading", "Title"))
    ]
    assert "Confirmation" not in headings


@pytest.mark.parametrize("value", ["x" * 5001, 5, ["a list"]])
def test_a_text_that_does_not_fit_is_refused(app_client, db, value):
    resp = app_client.post(
        "/api/incidents",
        json={"title": "Bad text", "facts": {"gdpr_likely_consequences": value}},
        headers=bearer(app_client, "analyst"),
    )
    assert resp.status_code == 422, resp.text


# --- the export -----------------------------------------------------------------


def test_the_export_holds_what_the_article_asks_for_and_is_on_the_record(app_client, db):
    compliance = bearer(app_client, "compliance")
    incident_id = _incident(app_client, "Exported breach", {**NOT_REPORTABLE, **TEXTS})
    classify_and_confirm(app_client, incident_id, compliance)
    text = _export(app_client)
    for wanted in (
        "Korppi Bank Oyj",
        "Article 33(5)",
        "Exported breach, as described.",
        EFFECTS,
        "Customers told; the export job now needs a second approval.",
        "People affected: 312",
        "No report needed",
        incident_id,
    ):
        assert wanted in text, wanted
    assert _export(app_client, "pdf") == "%PDF-"
    events = list(
        db.scalars(
            select(AuditEvent).where(AuditEvent.event_type == "breaches.exported").order_by(AuditEvent.seq)
        )
    )
    assert [e.payload["format"] for e in events] == ["docx", "pdf"]
    assert events[0].payload["breaches"] == 1 and len(events[0].payload["file_sha256"]) == 64
    assert events[0].actor_label and "Exported breach" not in events[0].summary
    assert "Exported breach" not in str(events[0].payload)
    assert "exported the breach register" in _page(app_client, "/audit?kind=exports")


def test_an_empty_register_can_be_shown_too(app_client, db):
    assert "No personal data breach is recorded." in _page(app_client)
    assert "Breaches: 0" in _export(app_client)


def test_an_old_alert_with_something_else_under_the_same_name_still_exports(app_client, db):
    incident_id = _incident(app_client, "From before the register", REPORTABLE)
    incident = db.get(Incident, incident_id)
    incident.facts = {**incident.facts, "gdpr_likely_consequences": ["phishing", "fraud"]}
    db.commit()
    assert "phishing" in _page(app_client) and "phishing" in _export(app_client)


def test_an_analyst_reads_the_register_but_takes_no_copy(app_client, db):
    page = _page(app_client, role="analyst")
    assert "/breaches/export" not in page
    resp = app_client.get("/breaches/export?fmt=pdf", follow_redirects=False)
    assert resp.status_code == 303 and "err=" in resp.headers["location"]
