"""The rest of GDPR (duty_service, individuals_service, draft_service):
telling the people a breach affects (Article 34), sending the authority the
rest later (Article 33(4)) and saying why a notification is late (33(1))."""

from __future__ import annotations

from datetime import date

import pytest
from conftest import (
    DEMO_WEBHOOK_PAYLOAD,
    PASSWORD,
    USERS,
    approve_checks,
    bearer,
    classify_and_confirm,
    filled,
    post_webhook,
    record_sent,
    send_draft,
)
from test_phase0_baseline import MAJOR, _classify_and_confirm_at, _world, hour

from app.models import CustomerConfig, Role, User
from app.models.customer_config import SINGLETON_ID
from app.services import (
    approval_service,
    breach_service,
    draft_service,
    duty_service,
    erasure_service,
    fallback_service,
    incident_service,
    individuals_service,
    next_step_service,
    rules_service,
)

HIGH_RISK = individuals_service.HIGH_RISK
NOTIFICATION, NOTICE = "gdpr_article_33", "gdpr_individuals"
WHY = "The exported file was encrypted and the key was never taken."
COMPLETE = {
    **MAJOR,
    "gdpr_data_subject_categories": "Retail clients",
    "gdpr_data_record_categories": "Names and account numbers, about 4,300 records",
    "gdpr_likely_consequences": "Phishing aimed at clients",
    "gdpr_measures_taken": "The mailbox was closed",
}


def _confirmed(db, monkeypatch, facts=MAJOR, *, described=True, **config):
    config = {"member_state": "FI", "entity_type": "credit_institution", "regimes": ["gdpr"], **config}
    user, incident = _world(db, facts, **config)
    if described:
        incident.description = "A client export was copied."
        db.commit()
    _classify_and_confirm_at(db, monkeypatch, incident, user, hour(2))
    return user, incident


def _other(db) -> User:
    other = db.query(User).filter_by(email="otto@x.io").first()
    if other is None:
        other = User(email="otto@x.io", full_name="Otto", hashed_password="x", role=Role.COMPLIANCE)
        db.add(other)
        db.commit()
    return other


def _config(db) -> CustomerConfig:
    return db.get(CustomerConfig, SINGLETON_ID)


def _draft(db, incident, stage, user, **kwargs):
    kwargs.setdefault("now", hour(3))
    return draft_service.generate_incident_draft(
        db, incident, _config(db), framework="gdpr", stage=stage, actor=user, **kwargs
    )


def _send(db, draft, user, at, **kwargs):
    """Approve the text and record it as sent, both at `at`."""
    if draft.placeholders:
        draft_service.edit_draft(db, draft, content=filled(draft.content), actor=user)
    draft_service.approve_draft(db, draft, actor=user, now=at)
    return record_sent(db, draft, user, submitted_at=at, now=at, **kwargs)


def _agree(db, incident):
    """A second person agrees with everything that waits for one."""
    for check in approval_service.blocking(incident):
        approval_service.approve(db, check, actor=_other(db))
    db.refresh(incident)


def _owed(incident) -> list[str | None]:
    return [duty.stage for duty in incident_service.open_duties(incident)]


def _claim(db, incident, user, condition="protected", reason=WHY):
    run = incident_service.latest_confirmed_run(incident)
    return individuals_service.claim(db, incident, run, condition=condition, reason=reason, actor=user)


# --- telling the people affected (Article 34(1) and (2)) -----------------------------


@pytest.mark.parametrize(
    ("answer", "owed"),
    [(True, [NOTICE]), (False, []), (None, [None])],  # nobody has said: that is asked first
)
def test_people_at_high_risk_are_told(db_session, monkeypatch, answer, owed):
    _, incident = _confirmed(db_session, monkeypatch, {**MAJOR, HIGH_RISK: answer})
    assert _owed(incident) == owed


def test_nobody_has_to_be_told_when_gdpr_does_not_apply(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, regimes=["dora"])
    assert NOTICE not in _owed(incident)
    with pytest.raises(draft_service.DraftNotAllowedError):
        _draft(db_session, incident, NOTICE, user)


def test_the_answer_is_enough_until_the_next_confirmation(db_session, monkeypatch):
    """A question is answered in the facts. What it leads to waits for a
    person to confirm the decision again."""
    user, incident = _confirmed(db_session, monkeypatch, {**MAJOR, HIGH_RISK: None})
    incident_service.update_facts(db_session, incident, facts={**MAJOR, HIGH_RISK: True}, actor=user)
    db_session.refresh(incident)
    assert _owed(incident) == [] and incident.review_opened_at is not None
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(4))
    assert _owed(incident) == [NOTICE]


def test_telling_the_people_settles_it_until_someone_disputes_it(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    notice = _send(db_session, _draft(db_session, incident, NOTICE, user), user, hour(5))
    assert notice.submission_verified  # nobody gives a reference for it
    assert _owed(incident) == [] and duty_service.individuals_told(incident) == hour(5)
    check = approval_service.blocking(incident)[-1]
    approval_service.reject(db_session, check, actor=_other(db_session), note="The mailing never left us.")
    db_session.refresh(incident)
    assert _owed(incident) == [NOTICE] and duty_service.individuals_told(incident) is None


def test_the_notice_asks_for_plain_words_and_holds_nothing_internal(db_session, monkeypatch):
    dpo = "Dana Data, dpo@acme.example"
    user, incident = _confirmed(db_session, monkeypatch, gdpr_dpo_contact=dpo)
    incident.title, incident.description = "db-prod-7 breached", "Attacker used svc_backup on 10.0.0.7"
    db_session.commit()
    draft = _draft(db_session, incident, NOTICE, user)
    for inside in ("db-prod-7", "svc_backup", incident.id, "Corvin", "Article"):
        assert inside not in draft.content
    assert dpo in draft.content
    # Article 34(2) with 33(3)(b), (c) and (d), and recital 86's advice.
    for heading in ("What Happened", "What It May Mean for You", "What We Have Done", "What You Can Do"):
        assert f"## {heading}" in draft.content
    assert len(draft.placeholders) == 5 and "clear and plain words" in draft.placeholders[0]


def test_no_number_of_hours_is_given_for_telling_people(db_session, monkeypatch):
    _, incident = _confirmed(db_session, monkeypatch)
    (duty,) = incident_service.open_duties(incident)
    assert "without undue delay" in duty.why and "hour" not in duty.why


# --- when they need not be told one by one (Article 34(3)) ---------------------------


@pytest.mark.parametrize("condition", ["protected", "risk_removed"])
def test_a_condition_counts_once_a_second_person_agrees(db_session, monkeypatch, condition):
    user, incident = _confirmed(db_session, monkeypatch)
    check = _claim(db_session, incident, user, condition)
    assert _owed(incident) == [NOTICE]  # still owed while it waits
    with pytest.raises(approval_service.ApprovalNotAllowed):
        approval_service.approve(db_session, check, actor=user)
    approval_service.approve(db_session, check, actor=_other(db_session))
    db_session.refresh(incident)
    assert _owed(incident) == []
    law = individuals_service.CONDITIONS[condition].law
    assert check.payload["law"] == law and law in check.summary


def test_a_refused_condition_changes_nothing(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    check = _claim(db_session, incident, user)
    with pytest.raises(individuals_service.ExemptionError):
        _claim(db_session, incident, user)  # one question at a time
    approval_service.reject(db_session, check, actor=_other(db_session), note="The key was in the same file.")
    db_session.refresh(incident)
    assert _owed(incident) == [NOTICE] and incident.review_opened_at is None
    _claim(db_session, incident, user, "risk_removed")  # another one may be claimed


def test_disproportionate_effort_still_needs_a_public_notice(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    check = _claim(db_session, incident, user, "disproportionate", "No address is known for most of them.")
    approval_service.approve(db_session, check, actor=_other(db_session))
    db_session.refresh(incident)
    (duty,) = incident_service.open_duties(incident)
    assert duty.stage == NOTICE and duty.what.startswith("Publish a notice") and "34(3)(c)" in duty.why
    _send(db_session, _draft(db_session, incident, NOTICE, user), user, hour(6))
    assert _owed(incident) == []


def test_a_condition_ends_with_the_decision_it_was_made_under(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    agreed = _claim(db_session, incident, user)
    approval_service.approve(db_session, agreed, actor=_other(db_session))
    db_session.refresh(incident)
    assert _owed(incident) == []
    more = {**MAJOR, "data_subjects_affected_count": 9000}
    incident_service.update_facts(db_session, incident, facts=more, actor=user)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(6))
    db_session.refresh(incident)
    assert _owed(incident) == [NOTICE]
    # The same for a claim nobody has answered yet.
    open_claim = _claim(db_session, incident, user)
    incident_service.update_facts(
        db_session, incident, facts={**more, "data_subjects_affected_count": 9001}, actor=user
    )
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(7))
    db_session.refresh(open_claim)
    assert open_claim.status == "lapsed"


def test_a_condition_needs_a_reason_and_a_breach_at_high_risk(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    with pytest.raises(approval_service.ApprovalReasonError):
        _claim(db_session, incident, user, reason="encrypted")
    with pytest.raises(individuals_service.ExemptionError):
        _claim(db_session, incident, user, "too_busy")
    _send(db_session, _draft(db_session, incident, NOTICE, user), user, hour(5))
    with pytest.raises(individuals_service.ExemptionError, match="already been told"):
        _claim(db_session, incident, user)


def test_no_condition_is_needed_when_the_risk_is_not_high(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, {**MAJOR, HIGH_RISK: False})
    with pytest.raises(individuals_service.ExemptionError, match="high risk"):
        _claim(db_session, incident, user)
    with pytest.raises(draft_service.DraftNotAllowedError):
        _draft(db_session, incident, NOTICE, user)


def test_the_reason_goes_when_the_incident_is_erased(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    other = _other(db_session)
    approval_service.approve(db_session, _claim(db_session, incident, user), actor=other)
    _send(db_session, _draft(db_session, incident, NOTIFICATION, user), user, hour(4))
    _agree(db_session, incident)
    incident_service.close_incident(db_session, incident, actor=user, root_cause="software_fault")
    erasure = erasure_service.request_incident_erasure(
        db_session, incident, basis="entered_by_mistake", note="Entered twice by mistake.", actor=user
    )
    approval_service.approve(db_session, erasure, actor=other)
    db_session.refresh(incident)
    (entry,) = breach_service.register(db_session).breaches
    assert entry.not_told and WHY not in entry.not_told and "34(3)(a)" in entry.not_told


# --- the rest later (Article 33(4)) --------------------------------------------------


def test_what_is_not_known_yet_may_follow(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, {**MAJOR, HIGH_RISK: False})
    missing = draft_service.not_known_yet(incident)
    assert missing == [
        "whose data it is",
        "what data and how many records",
        "the likely effects",
        "what is done about it",
    ]
    plain = _draft(db_session, incident, NOTIFICATION, user)
    assert duty_service.TO_FOLLOW not in plain.content
    first = _draft(db_session, incident, NOTIFICATION, user, rest_to_follow=True)
    assert first.content.count(duty_service.TO_FOLLOW) == 4
    _send(db_session, first, user, hour(4), authority_reference="TSV-1")
    _agree(db_session, incident)
    assert incident_service.open_obligations(incident) == []  # the 72 hours are met
    (duty,) = incident_service.open_duties(incident)
    assert duty.stage == NOTIFICATION and "4 things" in duty.why

    incident_service.update_facts(db_session, incident, facts={**COMPLETE, HIGH_RISK: False}, actor=user)
    db_session.refresh(incident)
    assert incident.review_opened_at is None  # words decide nothing
    second = _draft(db_session, incident, NOTIFICATION, user, now=hour(200))
    assert f"{hour(4):%Y-%m-%d %H:%M}" in second.content and "your reference TSV-1" in second.content
    assert "Retail clients" in second.content and "Reasons for the Delay" not in second.content
    _send(db_session, second, user, hour(200))
    assert _owed(incident) == []


def test_only_the_breach_notification_may_leave_things_for_later(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch)
    with pytest.raises(draft_service.DraftNotAllowedError):
        _draft(db_session, incident, NOTICE, user, rest_to_follow=True)


# --- reasons for a late notification (Article 33(1)) ---------------------------------


def test_a_late_notification_says_why(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, COMPLETE)
    in_time = _draft(db_session, incident, NOTIFICATION, user, now=hour(71))
    assert "Reasons for the Delay" not in in_time.content
    late = _draft(db_session, incident, NOTIFICATION, user, now=hour(73))
    assert "## Reasons for the Delay" in late.content
    assert any("after the time limit" in gap for gap in late.placeholders)


def test_a_text_written_in_time_is_not_approved_late_without_a_reason(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, COMPLETE)
    draft = _draft(db_session, incident, NOTIFICATION, user, now=hour(71))
    draft_service.edit_draft(db_session, draft, content=filled(draft.content), actor=user)
    with pytest.raises(draft_service.DraftNotAllowedError, match=r"33\(1\)"):
        draft_service.approve_draft(db_session, draft, actor=user, now=hour(73))
    draft_service.approve_draft(db_session, draft, actor=user, now=hour(71.5))


# --- what the notification says about the people -------------------------------------


def test_the_notification_says_where_telling_the_people_stands(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, COMPLETE)
    assert "have not been informed yet" in _draft(db_session, incident, NOTIFICATION, user).content
    approval_service.approve(db_session, _claim(db_session, incident, user), actor=_other(db_session))
    db_session.refresh(incident)
    agreed = _draft(db_session, incident, NOTIFICATION, user).content
    assert "not informed one by one" in agreed and "34(3)(a)" in agreed and WHY in agreed


def test_the_notification_names_who_was_told_and_when(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, COMPLETE)
    _send(db_session, _draft(db_session, incident, NOTICE, user), user, hour(5))
    text = _draft(db_session, incident, NOTIFICATION, user).content
    assert f"informed on {hour(5):%Y-%m-%d %H:%M}" in text


# --- the register, the Rules page and the paper form ---------------------------------


def test_the_register_says_whether_the_people_were_told(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, COMPLETE)

    def text() -> str:
        found = breach_service.register(db_session)
        return breach_service.register_text(found, _config(db_session), actor=user, now=hour(9))

    assert "**People affected told:** not yet" in text()
    approval_service.approve(db_session, _claim(db_session, incident, user), actor=_other(db_session))
    db_session.refresh(incident)
    assert "not yet, and they must be" not in text() and "agreed by Otto" in text() and WHY in text()


def test_the_rules_page_lists_both_with_their_start(db_session):
    _world(db_session, MAJOR, member_state="FI", entity_type="credit_institution", regimes=["gdpr"])
    (gdpr,) = [law for law in rules_service.overview(db_session, _config(db_session)) if law.regime == "gdpr"]
    rows = [v for v in gdpr.versions if v.what == "Who else to tell"]
    assert [v.law for v in rows] == ["GDPR Article 34(1)", "GDPR Article 33(4)"]
    starts = {v.applies_from for v in rows} | {
        c.applies_from for c in individuals_service.conditions("gdpr").values()
    }
    assert starts == {date(2018, 5, 25)}  # Article 99(2)


def test_the_paper_forms_ask_for_the_same(db_session):
    _world(db_session, MAJOR, member_state="FI", gdpr_dpo_contact="Dana Data", regimes=["gdpr"])
    text = fallback_service.pack_text(_config(db_session), now=hour(1))
    assert "Reasons for the Delay, If It Is Late" in text and "Dana Data" in text


# --- the pages and the API -----------------------------------------------------------


def _breach(client, **facts) -> str:
    """The demo alert under GDPR only, confirmed."""
    admin = bearer(client, "admin")
    config = {"member_state": "FI", "entity_type": "other", "regimes": ["gdpr"]}
    assert client.put("/api/config", json=config, headers=admin).status_code == 200
    payload = {**DEMO_WEBHOOK_PAYLOAD, "facts": {**DEMO_WEBHOOK_PAYLOAD["facts"], **facts}}
    incident_id = post_webhook(client, payload)["id"]
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    return incident_id


def _login(client, role="compliance"):
    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})


def test_an_incident_is_not_closed_before_the_people_are_told(app_client):
    incident_id = _breach(app_client)
    headers = bearer(app_client, "compliance")
    base = f"/api/incidents/{incident_id}"
    made = app_client.post(
        f"{base}/drafts", json={"framework": "gdpr", "stage": NOTIFICATION}, headers=headers
    )
    assert send_draft(app_client, incident_id, made.json()["id"], headers).status_code == 200
    approve_checks(app_client, incident_id)
    close = {"root_cause": "software_fault"}
    refused = app_client.post(f"{base}/close", json=close, headers=headers)
    assert refused.status_code == 409 and "Tell the people affected" in refused.json()["detail"]["message"]

    asked = app_client.post(
        f"{base}/individuals-exemption", json={"condition": "protected", "reason": WHY}, headers=headers
    )
    assert asked.status_code == 202 and asked.json()["approvals"][-1]["kind"] == "individuals_not_told"
    assert [d["stage"] for d in asked.json()["duties"]] == [NOTICE]
    assert app_client.post(f"{base}/close", json=close, headers=headers).status_code == 409
    assert approve_checks(app_client, incident_id)["duties"] == []
    assert app_client.post(f"{base}/close", json=close, headers=headers).status_code == 200
    again = app_client.post(
        f"{base}/individuals-exemption", json={"condition": "protected", "reason": WHY}, headers=headers
    )
    assert again.status_code == 409  # closed: nothing changes


def test_the_api_refuses_an_unknown_condition(app_client):
    incident_id = _breach(app_client)
    url = f"/api/incidents/{incident_id}/individuals-exemption"
    headers = bearer(app_client, "compliance")
    for body in ({"condition": "other", "reason": WHY}, {"condition": "protected", "reason": "short"}):
        assert app_client.post(url, json=body, headers=headers).status_code == 422


def test_the_page_leads_through_both(app_client):
    incident_id = _breach(app_client)
    _login(app_client)
    page = app_client.get(f"/incidents/{incident_id}").text
    assert (
        "they are told without undue delay (GDPR Article 34(1))" in " ".join(page.split())
        and "Draft it with the rest to follow" in page
    )
    assert "Draft the notice to the people affected" in page
    app_client.post(
        f"/incidents/{incident_id}/drafts",
        data={"framework": "gdpr", "stage": NOTIFICATION, "rest_to_follow": "yes"},
    )
    assert duty_service.TO_FOLLOW in app_client.get(f"/incidents/{incident_id}").text

    app_client.post(
        f"/incidents/{incident_id}/individuals-exemption", data={"condition": "protected", "reason": WHY}
    )
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "A second person must agree" in page
    assert "Until then the people affected must still be" in page and "deadline stays open" not in page
    approve_checks(app_client, incident_id)
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "need not be told one by one: The data was unreadable" in page
    assert "A second person agreed" in page and "they are told without undue delay" not in page


def test_the_page_says_who_the_notice_goes_to(app_client):
    incident_id = _breach(app_client)
    headers = bearer(app_client, "compliance")
    made = app_client.post(
        f"/api/incidents/{incident_id}/drafts", json={"framework": "gdpr", "stage": NOTICE}, headers=headers
    ).json()
    app_client.patch(
        f"/api/incidents/{incident_id}/drafts/{made['id']}",
        json={"content": filled(made["content"])},
        headers=headers,
    )
    app_client.post(f"/api/incidents/{incident_id}/drafts/{made['id']}/approve", headers=headers)
    _login(app_client)
    page = app_client.get(f"/incidents/{incident_id}").text
    start = page.index(f'id="draft-{made["id"]}"')
    card = page[start : page.index("</section>", start)]
    assert "When it went to the people affected" in card and "authority" not in card


def test_the_next_step_leads_to_the_notice(db_session, monkeypatch):
    user, incident = _confirmed(db_session, monkeypatch, COMPLETE)
    _send(db_session, _draft(db_session, incident, NOTIFICATION, user), user, hour(4))
    step = next_step_service.for_incident(incident, hour(5), incident.regulatory_profile or {})
    assert step.action.label == "Tell the people affected by the breach"


def test_only_those_who_may_send_the_notice_may_say_it_is_not_needed(app_client):
    incident_id = _breach(app_client)
    refused = app_client.post(
        f"/api/incidents/{incident_id}/individuals-exemption",
        json={"condition": "protected", "reason": WHY},
        headers=bearer(app_client, "analyst"),
    )
    assert refused.status_code == 403 and "compliance and admin" in refused.json()["detail"]
    _login(app_client, "analyst")
    assert "individuals-exemption" not in app_client.get(f"/incidents/{incident_id}").text


def test_one_person_alone_is_never_shown_as_two(app_client):
    """The emergency path settles it for now, and says so everywhere."""
    incident_id = _breach(app_client)
    headers = bearer(app_client, "compliance")
    asked = app_client.post(
        f"/api/incidents/{incident_id}/individuals-exemption",
        json={"condition": "protected", "reason": WHY},
        headers=headers,
    ).json()
    alone = app_client.post(
        f"/api/approvals/{asked['approvals'][-1]['id']}/emergency",
        json={"reason": "Everyone else is on leave until Monday."},
        headers=headers,
    )
    assert alone.status_code == 200
    _login(app_client)
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "One person settled this alone" in page and "A second person agreed" not in page
    register = app_client.get("/breaches").text
    assert "settled alone by" in register and "agreed by" not in register


def test_settings_keep_the_contact(app_client):
    admin = bearer(app_client, "admin")
    saved = app_client.put("/api/config", json={"gdpr_dpo_contact": " Dana  Data "}, headers=admin)
    assert saved.json()["gdpr_dpo_contact"] == "Dana Data"
