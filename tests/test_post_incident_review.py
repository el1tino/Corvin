"""The review after a major incident (DORA Article 13(2)), and what a UK firm
says of its own in the final report (SUP 15 Annex 15.1R)."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

import pytest
from conftest import bearer, classify_and_confirm
from test_duties import TOLD, _agree, _confirmed, _login, _reported_everything, _send, _set_recovered
from test_phase0_baseline import NOT_MAJOR, hour
from test_uk_deadlines import _alert, _resolve, _start
from test_uk_deadlines import _confirmed as _uk_confirmed
from test_uk_deadlines import _send as _uk_send

from app.audit.service import verify_full_trail
from app.models import AuditEvent, CustomerConfig
from app.models.customer_config import SINGLETON_ID
from app.services import (
    dashboard_service,
    incident_lock,
    incident_service,
    next_step_service,
    post_incident_service,
    rules_service,
)

ASK = "Say whether the incident disrupted core activities"
DO = "Review the incident and record what came out"
UK_DO = "Review the incident and put what came out on the FCA/PRA form"
DONE = {
    "disrupted": "yes",
    "reviewed_on": "2026-03-20",
    "alerts": "The first alert was picked up after 40 minutes. Too slow.",
    "escalation": "The duty manager was called at once.",
    "communication": "Customers were told late.",
    "changes": "The alert now goes to two people, since 1 April.",
}
ELSEWHERE = {"disrupted": "yes", "reviewed_on": "2026-03-20", "kept_at": "Ticket PIR-12"}


def _to_do(incident) -> list[str]:
    """What is open and has its place in this section."""
    return [d.what for d in incident_service.open_duties(incident) if d.section == "post-incident"]


def _save(db, incident, user, values, **kwargs):
    run = incident_service.latest_confirmed_run(incident)
    return post_incident_service.save(db, incident, run, values, actor=user, **kwargs)


def _over(db, monkeypatch, facts=TOLD):
    """A major incident whose activities are back, and nothing else to send
    before the next report."""
    user, incident = _confirmed(db, monkeypatch, facts)
    _set_recovered(db, incident, user, hour(20))
    return user, incident


# --- when it is asked for ------------------------------------------------------------


def test_the_review_is_asked_for_once_the_incident_is_over(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, TOLD)
    assert _to_do(incident) == []  # people are still dealing with it
    _set_recovered(db_session, incident, user, hour(20))
    assert _to_do(incident) == [ASK]


def test_what_is_more_urgent_comes_first(db_session, monkeypatch):
    facts = {key: value for key, value in TOLD.items() if not key.startswith("clients_")}
    _, incident = _over(db_session, monkeypatch, facts)
    first, last = incident_service.open_duties(incident)
    assert "clients" in first.what and last.what == ASK


def test_or_once_the_final_report_is_sent(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, TOLD)
    for stage, at in (("dora_initial", 3), ("dora_intermediate", 24), ("dora_final", 72)):
        _send(db_session, incident, stage, user, hour(at))
    assert _to_do(incident) == [ASK]


def test_an_incident_that_is_not_major_needs_none(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, NOT_MAJOR)
    _set_recovered(db_session, incident, user, hour(20))
    assert _to_do(incident) == []
    with pytest.raises(post_incident_service.NotNeeded, match="not confirmed as major"):
        _save(db_session, incident, user, DONE)


# --- what settles it -----------------------------------------------------------------


@pytest.mark.parametrize("answer", ["no", "exempt"])
def test_no_review_is_owed_when_core_activities_were_not_disrupted(db_session, monkeypatch, answer):
    """Nor by an entity to which Article 16(1) applies instead of Article 13."""
    user, incident = _over(db_session, monkeypatch)
    _save(db_session, incident, user, {"disrupted": answer})
    assert _to_do(incident) == [] == post_incident_service.missing(incident)


def test_a_no_leaves_the_rest_out(db_session, monkeypatch):
    """The page hides the other questions then, so what is in them counts for nothing."""
    user, incident = _over(db_session, monkeypatch)
    _save(db_session, incident, user, {**DONE, "disrupted": "no", "reviewed_on": "2099-01-01"})
    assert incident.post_incident_review == {"disrupted": "no"}


@pytest.mark.parametrize("answers", [DONE, ELSEWHERE], ids=["in Corvin", "in another tool"])
def test_the_review_is_done(db_session, monkeypatch, answers):
    user, incident = _over(db_session, monkeypatch)
    _save(db_session, incident, user, {"disrupted": "yes"})
    assert _to_do(incident) == [DO]
    _save(db_session, incident, user, answers)
    assert _to_do(incident) == []
    assert incident.post_incident_review == answers


@pytest.mark.parametrize("left_out", ["reviewed_on", "alerts", "escalation", "communication", "changes"])
def test_what_the_article_asks_for_cannot_be_left_out(db_session, monkeypatch, left_out):
    user, incident = _over(db_session, monkeypatch)
    _save(db_session, incident, user, {**DONE, left_out: " "})
    assert _to_do(incident) == [DO]
    assert len(post_incident_service.missing(incident)) == 1


def test_the_day_is_asked_for_wherever_the_review_is_kept(db_session, monkeypatch):
    user, incident = _over(db_session, monkeypatch)
    _save(db_session, incident, user, {**ELSEWHERE, "reviewed_on": None})
    assert post_incident_service.missing(incident) == ["the day of the review"]


# --- what is refused -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("wrong", "why"),
    [
        ({"reviewed_on": (date.today() + timedelta(days=2)).isoformat()}, "in the future"),
        ({"reviewed_on": "2026-02-01"}, "before the incident"),
        ({"reviewed_on": "last week"}, "Choose the day"),
        ({"disrupted": "perhaps"}, "Choose whether"),
        ({"changes": "x" * 5001}, "at most 5000"),
        ({"changes": 7}, "as text"),
    ],
)
def test_a_wrong_answer_saves_nothing(db_session, monkeypatch, wrong, why):
    user, incident = _over(db_session, monkeypatch)
    with pytest.raises(post_incident_service.ReviewError, match=why):
        _save(db_session, incident, user, {**DONE, **wrong})
    assert incident.post_incident_review is None


def test_two_people_do_not_overwrite_each_other(db_session, monkeypatch):
    user, incident = _over(db_session, monkeypatch)
    seen = post_incident_service.version(incident)
    _save(db_session, incident, user, DONE, seen=seen)
    with pytest.raises(incident_lock.ChangedMeanwhile):
        _save(db_session, incident, user, ELSEWHERE, seen=seen)
    assert incident.post_incident_review == DONE


def test_it_is_on_the_record_by_name(db_session, monkeypatch):
    user, incident = _over(db_session, monkeypatch)
    assert _save(db_session, incident, user, DONE)
    assert not _save(db_session, incident, user, DONE)  # nothing changed, so nothing is recorded
    _save(db_session, incident, user, {**DONE, "changes": "None needed."})
    first, second = [
        e for e in db_session.query(AuditEvent) if e.event_type == "incident.post_incident_review_saved"
    ]
    assert "Cara" in first.summary and "the review after the incident" in first.summary
    assert second.payload["changes"] == {"changes": {"from": DONE["changes"], "to": "None needed."}}
    assert verify_full_trail(db_session).ok


# --- closing, the page and the API ---------------------------------------------------


def _all_sent(client, **facts) -> str:
    return _reported_everything(client, clients_financial_interests_affected=False, **facts)


def _put(client, incident_id, answers, role="compliance"):
    return client.put(
        f"/api/incidents/{incident_id}/post-incident-review", json=answers, headers=bearer(client, role)
    )


def _close(client, incident_id, role="analyst", **body):
    return client.post(
        f"/api/incidents/{incident_id}/close",
        json={"root_cause": "software_fault", **body},
        headers=bearer(client, role),
    )


def test_an_incident_is_not_closed_before_its_review(app_client):
    incident_id = _all_sent(app_client)
    refused = _close(app_client, incident_id)
    assert refused.status_code == 409
    assert [d["what"] for d in refused.json()["detail"]["open_duties"]] == [ASK]
    saved = _put(app_client, incident_id, ELSEWHERE, role="analyst")
    assert saved.status_code == 200, saved.text
    assert saved.json()["post_incident_review"] == ELSEWHERE and saved.json()["duties"] == []
    assert _close(app_client, incident_id).status_code == 200
    # Closed, so its review takes no change either.
    assert _put(app_client, incident_id, {"disrupted": "no"}).status_code == 409


def test_compliance_can_close_it_with_a_reason(app_client):
    incident_id = _all_sent(app_client)
    closed = _close(
        app_client,
        incident_id,
        role="compliance",
        exception="legal_advice_not_applicable",
        justification="The review is planned for the next quarter.",
    )
    assert closed.status_code == 200, closed.text
    export = app_client.get(
        f"/api/incidents/{incident_id}/audit/export", headers=bearer(app_client, "compliance")
    ).json()
    [event] = [e for e in export["events"] if e["event_type"] == "incident.closed"]
    assert event["content"]["payload"]["open_duties"] == [ASK]


def test_the_api_says_what_is_wrong(app_client):
    incident_id = _all_sent(app_client)
    future = (datetime.now(UTC) + timedelta(days=3)).date().isoformat()
    refused = _put(app_client, incident_id, {**DONE, "reviewed_on": future})
    assert refused.status_code == 422 and "in the future" in refused.json()["detail"]
    assert _put(app_client, incident_id, {"disrupted": "yes", "typo": "x"}).status_code == 422
    other = app_client.post(
        "/api/incidents", json={"title": "Small", "facts": {}}, headers=bearer(app_client, "analyst")
    ).json()["id"]
    assert _put(app_client, other, DONE).status_code == 409


def test_the_page_asks_shows_and_saves(app_client):
    incident_id = _all_sent(app_client)
    _login(app_client, "analyst")
    page = app_client.get(f"/incidents/{incident_id}").text
    assert 'id="post-incident"' in page and 'href="#post-incident"' in page and ASK in page
    sent = {**DONE, "seen": page.split('name="seen" value="')[-1].split('"')[0]}
    half = app_client.post(
        f"/incidents/{incident_id}/post-incident-review",
        data={**sent, "changes": ""},
        follow_redirects=True,
    )
    assert "Saved. Still missing: what was changed or will be" in half.text and DO in half.text
    done = app_client.post(
        f"/incidents/{incident_id}/post-incident-review", data={**DONE}, follow_redirects=True
    )
    assert "Review saved" in done.text and DO not in done.text
    assert DONE["changes"] in done.text and "2026-03-20" in done.text
    wrong = app_client.post(
        f"/incidents/{incident_id}/post-incident-review",
        data={**DONE, "reviewed_on": "2999-01-01"},
        follow_redirects=True,
    )
    assert "Nothing saved. The day of the review is in the future" in wrong.text


def test_the_section_is_only_there_for_a_major_incident(app_client):
    incident_id = app_client.post(
        "/api/incidents", json={"title": "Small", "facts": {}}, headers=bearer(app_client, "analyst")
    ).json()["id"]
    _login(app_client, "analyst")
    assert 'id="post-incident"' not in app_client.get(f"/incidents/{incident_id}").text


def test_it_is_the_next_thing_to_do_when_every_report_is_sent(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, TOLD)
    for stage, at in (("dora_initial", 3), ("dora_intermediate", 24), ("dora_final", 72)):
        _send(db_session, incident, stage, user, hour(at))
    _agree(db_session, incident)
    row = dashboard_service.build_row(incident, hour(80))
    assert (row.next_action.label, row.next_action.section) == (ASK, "post-incident")
    step = next_step_service.for_incident(incident, hour(80), incident.regulatory_profile or {})
    assert "Article 13(2)" in step.why


def test_the_rules_page_lists_it(db_session, monkeypatch):
    _confirmed(db_session, monkeypatch, TOLD)
    config = db_session.get(CustomerConfig, SINGLETON_ID)
    (dora,) = [law for law in rules_service.overview(db_session, config) if law.regime == "dora"]
    (row,) = [v for v in dora.versions if v.what == "After the incident"]
    assert row.law == "Regulation 2022/2554, Article 13(2)" and row.applies_from == date(2025, 1, 17)


# --- a UK firm that sends the detailed report ----------------------------------------


UK_ANSWERS = {
    "closed": "2026-10-20T12:00:00+00:00",
    "lessons": "The change went out without a test.",
    "remedial": "2026-12-01: Test every change",
}


def test_a_uk_firm_reviews_it_once_it_is_resolved(db_session, monkeypatch):
    user, incident = _uk_confirmed(db_session, monkeypatch)
    assert _to_do(incident) == []
    _resolve(db_session, incident, user, hour(5))
    assert _to_do(incident) == [UK_DO]
    incident.uk_form = {k: v for k, v in UK_ANSWERS.items() if k != "lessons"}
    assert _to_do(incident) == [UK_DO]
    incident.uk_form = UK_ANSWERS
    assert _to_do(incident) == []
    # Its answers are on the regulators' form, so there is nothing to save here.
    with pytest.raises(post_incident_service.NotNeeded, match="FCA/PRA form"):
        _save(db_session, incident, user, DONE)


def test_the_final_report_settles_it_for_a_uk_firm(db_session, monkeypatch):
    user, incident = _uk_confirmed(db_session, monkeypatch)
    for stage, at in (("uk_initial", 4), ("uk_final", 60)):
        if stage == "uk_final":
            _resolve(db_session, incident, user, hour(40))
        _uk_send(db_session, incident, stage, user, hour(at))
    assert _to_do(incident) == []


def test_a_uk_firm_that_reports_in_short_is_not_asked(db_session, monkeypatch):
    user, incident = _uk_confirmed(db_session, monkeypatch, firm="uk_fca_firm")
    _resolve(db_session, incident, user, hour(5))
    assert _to_do(incident) == []


def test_the_uk_page_shows_what_the_form_says(app_client):
    _start(app_client)
    incident_id = _alert(app_client)
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    page = app_client.get(f"/incidents/{incident_id}").text
    section = page.split('id="post-incident"')[1].split("</section>")[0]
    assert "Not answered yet" in section and f"/incidents/{incident_id}/uk-form" in section
    assert "DORA" not in section and "<form" not in section
    assert "asked for once the incident is resolved" in section


def test_the_uk_page_stops_announcing_what_is_answered(app_client):
    _start(app_client)
    incident_id = _alert(app_client)
    headers = bearer(app_client, "compliance")
    classify_and_confirm(app_client, incident_id, headers)
    given = {
        "closed": "2026-10-06T09:00:00Z",
        "lessons": "The failover was never tried.",
        "remedial": "2026-11-02: Try the failover every month",
    }
    response = app_client.patch(
        f"/api/incidents/{incident_id}/uk-form", json={"answers": given}, headers=headers
    )
    assert response.status_code == 200, response.text
    page = app_client.get(f"/incidents/{incident_id}").text
    section = page.split('id="post-incident"')[1].split("</section>")[0]
    assert "The failover was never tried." in section and "Not answered yet" not in section
    assert "asked for once the incident is resolved" not in section
