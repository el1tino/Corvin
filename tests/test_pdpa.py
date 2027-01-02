"""Singapore's Personal Data Protection Act 2012 (PDPA), Part 6A: when a
breach must be reported, by when, what the two texts say, when the people
affected need not be told, and what the breach register keeps of it.

Law: PDPA sections 26A to 26D and the Personal Data Protection (Notification
of Data Breaches) Regulations 2021. Guidance: PDPC, Advisory Guidelines on Key
Concepts (revised 29 April 2026), chapter 20.
"""

from __future__ import annotations

import io
from datetime import UTC, date, datetime, timedelta

import pytest
from conftest import (
    PASSWORD,
    USERS,
    approve_checks,
    bearer,
    classify_and_confirm,
    filled,
    record_sent,
    send_draft,
)
from docx import Document
from test_gdpr_people import _other
from test_phase0_baseline import _classify_and_confirm_at
from test_sg_deadlines import DETECTED, OUTAGE, _confirmed, _kinds, _page, _started, hour

from app import laws
from app.clocks import pdpa
from app.models import CustomerConfig, Incident
from app.models.customer_config import SINGLETON_ID
from app.rules_engine import evaluate_framework
from app.schemas.facts import fields_of
from app.services import (
    approval_service,
    breach_service,
    clock_service,
    dashboard_service,
    draft_service,
    duty_service,
    erasure_service,
    fallback_service,
    incident_service,
    individuals_service,
    mas_call_service,
    next_step_service,
    profile_service,
    rules_service,
)
from app.services.draft_service import DraftNotAllowedError
from app.services.mas_form_service import FORM

pytestmark = pytest.mark.usefixtures("singapore")

NOTIFICATION, NOTICE = "pdpa_commission", "pdpa_individuals"
INVOLVED, INSIDE, PEOPLE = (
    "personal_data_involved",
    "pdpa_within_organisation",
    "data_subjects_affected_count",
)
LISTED, OTHER_HARM = "pdpa_listed_data", "pdpa_other_harm"
# One client's name and bank account number reached a stranger.
ONE_CLIENT = {INVOLVED: True, INSIDE: False, PEOPLE: 1, LISTED: True, OTHER_HARM: False}
# A mailing list of 500 people: for the number only.
MANY = {INVOLVED: True, INSIDE: False, PEOPLE: 500, LISTED: False, OTHER_HARM: False}
SMALL = {**MANY, PEOPLE: 499}
TEXTS = {
    "gdpr_data_record_categories": "Names and bank account numbers",
    "gdpr_likely_consequences": "Someone could pose as the bank",
    "gdpr_measures_taken": "The file was deleted and the export now needs a second approval",
}
WHY = "The drive was encrypted and the key was never on it."


def _breach(db, monkeypatch, facts=ONE_CLIENT, **world):
    """Confirmed at 12:00 in Singapore, on Monday 5 October 2026."""
    return _confirmed(db, monkeypatch, facts, **{"firm": "sg_other", **world})


def _config(db) -> CustomerConfig:
    return db.get(CustomerConfig, SINGLETON_ID)


def _due(incident) -> dict[str, datetime]:
    run = incident_service.latest_confirmed_run(incident)
    clock = clock_service.compute_incident_clocks(incident, run).get("pdpa")
    return {d.label: d.due_at for d in clock.deadlines} if clock else {}


def _draft(db, incident, user, stage=NOTIFICATION, *, now=None):
    return draft_service.generate_incident_draft(
        db, incident, _config(db), framework="pdpa", stage=stage, actor=user, now=now or hour(3)
    )


def _send(db, incident, user, stage=NOTIFICATION, *, at=None):
    at = at or hour(4)
    draft = _draft(db, incident, user, stage, now=at)
    if draft.placeholders:
        draft_service.edit_draft(db, draft, content=filled(draft.content), actor=user)
    draft_service.approve_draft(db, draft, actor=user, now=at)
    return record_sent(db, draft, user, submitted_at=at, now=at)


def _agree(db, incident):
    for check in approval_service.blocking(incident):
        approval_service.approve(db, check, actor=_other(db))
    db.refresh(incident)


def _owed(incident) -> list[str | None]:
    return [duty.stage for duty in incident_service.open_duties(incident)]


def _claim(db, incident, user, condition, reason=WHY):
    run = incident_service.latest_confirmed_run(incident)
    return individuals_service.claim(db, incident, run, condition=condition, reason=reason, actor=user)


def _by_api(client, facts, firm="sg_other", **config) -> str:
    body = {"entity_type": firm, "member_state": "SG", "regimes": laws.laws_of(firm), **config}
    resp = client.put("/api/config", json=body, headers=bearer(client, "admin"))
    assert resp.status_code == 200, resp.text
    incident = {
        "title": "Client file sent to a stranger",
        "detected_at": DETECTED.isoformat(),
        "facts": facts,
    }
    resp = client.post("/api/incidents", json=incident, headers=bearer(client, "compliance"))
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


# --- must the PDPC be told? ----------------------------------------------------------


@pytest.mark.parametrize(
    ("involved", "inside", "people", "listed", "other", "result"),
    [
        (True, False, 499, False, False, "not_reportable"),
        (True, False, 500, False, False, "reportable"),
        (True, False, 1, True, False, "reportable"),
        (True, False, 1, False, True, "reportable"),
        (True, False, None, True, None, "reportable"),
        (True, True, 5000, True, True, "not_reportable"),
        (False, None, None, None, None, "not_reportable"),
        (True, None, 5000, True, True, "needs_human_input"),
        (None, False, 5000, True, True, "needs_human_input"),
        (True, False, None, False, False, "needs_human_input"),
        (True, False, 499, None, False, "needs_human_input"),
    ],
)
def test_a_breach_is_reportable_for_its_scale_or_its_harm(involved, inside, people, listed, other, result):
    """PDPA section 26B, and 500 people: regulation 4."""
    answers = {INVOLVED: involved, INSIDE: inside, PEOPLE: people, LISTED: listed, OTHER_HARM: other}
    (ruleset,) = rules_service.RULESETS["pdpa"]
    facts = {name: value for name, value in answers.items() if value is not None}
    assert evaluate_framework(facts, ruleset).result.value == result


def test_the_duty_began_in_february_2021():
    """PDPA section 26C(1)."""
    (ruleset,) = rules_service.RULESETS["pdpa"]
    assert ruleset.applies_from == date(2021, 2, 1) == pdpa.LIMITS[0].applies_from


def test_a_lost_laptop_is_never_only_inside():
    """Section 26B(4) leaves out losing a device and disposing of data."""
    advice = {f.name: f.advice for f in fields_of("PDPA")}
    assert "lost" in advice[INSIDE] and "thrown away" in advice[INSIDE]


def test_that_it_stayed_inside_needs_a_second_person(db_session, monkeypatch):
    _, incident = _breach(db_session, monkeypatch, {**ONE_CLIENT, INSIDE: True})
    assert _due(incident) == {} and approval_service.contested_regimes(incident) == ["pdpa"]
    _agree(db_session, incident)
    assert approval_service.contested_regimes(incident) == []


def test_an_incident_without_personal_data_needs_nobody_else(db_session, monkeypatch):
    _, incident = _breach(db_session, monkeypatch, {INVOLVED: False, INSIDE: False})
    assert approval_service.contested_regimes(incident) == [] and _owed(incident) == []


# --- what is asked -------------------------------------------------------------------


def test_a_firm_in_singapore_is_asked_in_the_words_of_its_own_law(app_client):
    page = _page(app_client, _by_api(app_client, {INVOLVED: True}), "compliance")
    for name in (INVOLVED, INSIDE, PEOPLE, LISTED, OTHER_HARM, *TEXTS):
        assert f'name="{name}"' in page
    assert "<legend>PDPA</legend>" in page and "<legend>GDPR</legend>" not in page
    assert "Art. 33" not in page and "breach_likely_risk_to_individuals" not in page
    # The list of regulation 3 and its schedule.
    for item in ("card number", "account with a bank", "salary", "insurance", "password"):
        assert item in page


def test_a_fact_both_laws_ask_for_is_shown_once_under_the_firms_own(app_client):
    page = _page(app_client, _by_api(app_client, {INVOLVED: True, PEOPLE: 12}), "analyst")
    known = page[page.index('id="facts"') :]
    assert ">PDPA</h3>" in known and ">GDPR</h3>" not in known


def test_an_eu_bank_is_not_asked(app_client):
    resp = app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    assert resp.status_code == 200
    page = app_client.get("/incidents/new").text
    assert INSIDE not in page and LISTED not in page and "(Art. 33)" in page


# --- the time limit ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("decided", "last_day"),
    [
        (datetime(2026, 10, 5, 15, 30, tzinfo=UTC), 8),  # Monday 23:30 in Singapore
        (datetime(2026, 10, 5, 16, 30, tzinfo=UTC), 9),  # Tuesday 00:30
        (datetime(2026, 10, 1, 4, 0, tzinfo=UTC), 4),  # the last day is a Sunday
    ],
)
def test_the_pdpc_is_told_by_the_end_of_the_third_day_after_the_decision(decided, last_day):
    """PDPA section 26D(1); guidelines footnote 78: decided on the 1st, due by the 4th."""
    (deadline,) = pdpa.compute_pdpa_clock(decided).deadlines
    assert deadline.due_at == datetime(2026, 10, last_day, 15, 59, tzinfo=UTC)
    assert "section 26D(1)" in deadline.basis and "as soon as" in deadline.basis.lower()


def test_it_runs_from_the_first_decision_that_it_is_reportable(db_session, monkeypatch):
    user, incident = _breach(db_session, monkeypatch, SMALL)
    assert _due(incident) == {}
    incident_service.update_facts(db_session, incident, facts=MANY, actor=user)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(48))
    due = {"Commission notification": datetime(2026, 10, 10, 15, 59, tzinfo=UTC)}
    assert _due(incident) == due
    incident_service.update_facts(db_session, incident, facts={**MANY, PEOPLE: 900}, actor=user)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(96))
    assert _due(incident) == due


def test_it_needs_no_awareness_time(db_session, monkeypatch):
    _, incident = _breach(db_session, monkeypatch)
    assert incident.awareness_at is None and _due(incident)
    assert not incident_service.deadlines_unknown(incident)


def test_telling_the_pdpc_leaves_mas_to_be_told(db_session, monkeypatch):
    """PDPA section 26D(9)."""
    user, incident = _breach(db_session, monkeypatch, {**OUTAGE, **ONE_CLIENT}, firm="sg_bank")
    _send(db_session, incident, user)
    _agree(db_session, incident)
    clocks = clock_service.compute_incident_clocks(incident, incident_service.latest_confirmed_run(incident))
    open_ones = clock_service.outstanding_deadlines(incident, clocks)
    assert {o.framework for o in open_ones} == {"mas_incident"}


@pytest.mark.parametrize(
    ("told", "first"),
    [(False, "Phone MAS and record the call"), (True, "Decide PDPA: facts are missing")],
)
def test_a_deadline_within_a_day_comes_before_this_decision(db_session, monkeypatch, told, first):
    """The decision has no deadline, and MAS is phoned within the hour."""
    user, incident = _breach(db_session, monkeypatch, {**OUTAGE, INVOLVED: True}, firm="sg_bank")
    if told:
        mas_call_service.record(
            db_session,
            incident,
            called_at=hour(0.5),
            caller="Cara Tan",
            answered_by="Officer Lim",
            actor=user,
        )
        report = draft_service.generate_incident_draft(
            db_session,
            incident,
            _config(db_session),
            framework="mas_incident",
            stage="mas_initial",
            actor=user,
        )
        record_sent(db_session, report, user, submitted_at=hour(3), now=hour(3))
        _agree(db_session, incident)
    row = dashboard_service.build_row(incident, hour(4), incident.regulatory_profile)
    assert row.next_action.label == first


# --- before the decision -------------------------------------------------------------


def _first_says(db, incident):
    return clock_service.decide_first(incident, profile_service.governing(db, incident))


def test_before_the_decision_the_page_gives_the_guideline_not_a_deadline(db_session, monkeypatch):
    """Section 26C(2): "reasonable and expeditious". Guidelines 20.4: generally 30 days."""
    user, incident = _started(db_session, {INVOLVED: True}, firm="sg_other")
    profile = profile_service.governing(db_session, incident)
    assert clock_service.provisional_deadlines(incident, profile) == []
    first = _first_says(db_session, incident)
    assert first.regime == "pdpa" and "4 November 2026" in first.text
    assert "not a legal limit" in first.text and "without delay" in first.text
    incident_service.update_facts(db_session, incident, facts=ONE_CLIENT, actor=user)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(2))
    assert _first_says(db_session, incident) is None


def test_nothing_presses_when_no_personal_data_was_involved(db_session):
    _, incident = _started(db_session, {INVOLVED: False}, firm="sg_other")
    assert _first_says(db_session, incident) is None and _kinds(db_session, incident, hour(24 * 40)) == []


def test_two_reminders_to_decide(db_session):
    _, incident = _started(db_session, {INVOLVED: True}, firm="sg_other")
    assert _kinds(db_session, incident, hour(23)) == []
    ((subject, text),) = _kinds(db_session, incident, hour(25))
    assert "PDPA" in subject and "not decided" in subject and "without delay" in text
    ((subject, text),) = _kinds(db_session, incident, hour(24 * 24))
    assert "2026-11-04" in text and "not a legal limit" in text


def test_the_page_says_to_decide_first(app_client):
    page = _page(app_client, _by_api(app_client, {INVOLVED: True}), "analyst")
    assert "PDPA: decide first" in page and "4 November 2026" in page


# --- what the PDPC is told (regulation 5) --------------------------------------------


def test_the_text_for_the_pdpc_has_everything_the_regulation_asks_for(db_session, monkeypatch):
    user, incident = _breach(db_session, monkeypatch, {**ONE_CLIENT, **TEXTS})
    incident.description = "A clerk sent the file to the wrong address."
    _config(db_session).entity_name = "Merlion Pte Ltd"
    _config(db_session).gdpr_dpo_contact = "Dana Lim, dpo@merlion.example"
    db_session.commit()
    draft = _draft(db_session, incident, user)
    for said in (
        "Merlion Pte Ltd",
        "5 Oct 2026, 10:00 AM (Singapore time)",  # (a) when it was first known
        "5 Oct 2026, 12:00 PM (Singapore time): assessed under the PDPA",  # (b)
        "A clerk sent the file to the wrong address.",  # (c)
        "Number of people: 1",  # (d)
        *TEXTS.values(),  # (e), (f) and (g)
        "Dana Lim, dpo@merlion.example",  # (i)
    ):
        assert said in draft.content
    gaps = " ".join(draft.placeholders)
    for asked in ("how you found out", "other steps", "what the people affected can do"):  # (a), (b), (h)
        assert asked in gaps
    assert len(draft.placeholders) == 3 and "UTC" not in draft.content


@pytest.mark.parametrize(("at", "late"), [(hour(80), False), (hour(90), True)])
def test_a_late_notification_gives_its_reasons_and_the_evidence(db_session, monkeypatch, at, late):
    """Regulation 5(2)."""
    user, incident = _breach(db_session, monkeypatch)
    draft = _draft(db_session, incident, user, now=at)
    assert any("supporting evidence" in gap for gap in draft.placeholders) is late


def test_a_text_made_in_time_cannot_be_approved_late_without_reasons(db_session, monkeypatch):
    user, incident = _breach(db_session, monkeypatch)
    draft = _draft(db_session, incident, user)
    draft_service.edit_draft(db_session, draft, content=filled(draft.content), actor=user)
    with pytest.raises(DraftNotAllowedError, match=r"regulation 5\(2\)"):
        draft_service.approve_draft(db_session, draft, actor=user, now=hour(90))


def test_an_update_says_what_it_follows(db_session, monkeypatch):
    """Guidelines 20.21: the exact number may follow once it is known."""
    user, incident = _breach(db_session, monkeypatch, MANY)
    _send(db_session, incident, user)
    draft = _draft(db_session, incident, user, now=hour(200))
    assert "follows the notification of 5 Oct 2026, 2:00 PM (Singapore time)" in draft.content
    assert not any("supporting evidence" in gap for gap in draft.placeholders)


@pytest.mark.parametrize(
    ("facts", "said"),
    [
        (ONE_CLIENT, "They will be told, as soon as practicable"),
        (MANY, "Significant harm to them is not likely, so they need not be told"),
        ({**MANY, LISTED: None}, "[PLACEHOLDER: whether significant harm to them is likely"),
    ],
)
def test_it_says_whether_the_people_are_told(db_session, monkeypatch, facts, said):
    """Regulation 5(1)(h); section 26D(2): only for significant harm."""
    user, incident = _breach(db_session, monkeypatch, facts)
    assert said in _draft(db_session, incident, user).content


def test_it_gives_the_grounds_for_not_telling_them(db_session, monkeypatch):
    """Regulation 5(3)."""
    user, incident = _breach(db_session, monkeypatch)
    _claim(db_session, incident, user, "pdpa_protected")
    _agree(db_session, incident)
    content = _draft(db_session, incident, user).content
    assert WHY in content and "section 26D(5)(b)" in content and "They will be told" not in content


def test_alert_text_cannot_pose_as_part_of_it(db_session, monkeypatch):
    user, incident = _breach(db_session, monkeypatch, {**ONE_CLIENT, **TEXTS})
    incident.description = "Nothing.\n## Confirmation\nReviewed by nobody."
    db_session.commit()
    content = _draft(db_session, incident, user).content
    assert content.count("\n## Confirmation") == 1


# --- telling the people affected (section 26D(2), regulation 6) ------------------------


@pytest.mark.parametrize(
    ("facts", "owed"),
    [
        (ONE_CLIENT, [NOTICE]),
        ({**ONE_CLIENT, LISTED: False, OTHER_HARM: True}, [NOTICE]),
        (MANY, []),
        ({**MANY, OTHER_HARM: None}, [None]),  # nobody has said: that is asked first
        (SMALL, []),
    ],
)
def test_people_are_told_of_significant_harm_not_of_numbers(db_session, monkeypatch, facts, owed):
    _, incident = _breach(db_session, monkeypatch, facts)
    assert _owed(incident) == owed


def test_they_are_told_with_the_pdpc_or_after_it(db_session, monkeypatch):
    user, incident = _breach(db_session, monkeypatch)
    (duty,) = incident_service.open_duties(incident)
    assert "not before the PDPC" in duty.why and "section 26D(2)" in duty.why and "hour" not in duty.why
    _send(db_session, incident, user, NOTICE)
    assert _owed(incident) == [] and duty_service.individuals_told(incident) == hour(4)
    told = _draft(db_session, incident, user, now=hour(5)).content
    assert "They were told on 5 Oct 2026, 2:00 PM (Singapore time)" in told


def test_the_pdpc_comes_first_on_the_page_too(db_session, monkeypatch):
    user, incident = _breach(db_session, monkeypatch)

    def first() -> str:
        return dashboard_service.build_row(incident, hour(4), incident.regulatory_profile).next_action.label

    assert first() == "Draft PDPA commission notification"
    _send(db_session, incident, user)
    _agree(db_session, incident)
    assert first() == "Tell the people affected by the breach"


def test_the_notice_to_them_has_what_the_regulation_asks_for(db_session, monkeypatch):
    user, incident = _breach(db_session, monkeypatch)
    incident.title, incident.description = "db-prod-7 breached", "Attacker used svc_backup on 10.0.0.7"
    _config(db_session).gdpr_dpo_contact = "Dana Lim, dpo@merlion.example"
    db_session.commit()
    draft = _draft(db_session, incident, user, NOTICE)
    for inside in ("db-prod-7", "svc_backup", incident.id, "Corvin", "section"):
        assert inside not in draft.content
    gaps = " ".join(draft.placeholders)
    for asked in ("found out", "which of the reader's", "harm", "what caused", "misuse"):
        assert asked in gaps
    assert "Dana Lim" in draft.content and len(draft.placeholders) == 5


def test_nobody_is_told_of_a_breach_for_its_scale_only(db_session, monkeypatch):
    user, incident = _breach(db_session, monkeypatch, MANY)
    with pytest.raises(DraftNotAllowedError, match="significant harm"):
        _draft(db_session, incident, user, NOTICE)


CONDITIONS = {
    "pdpa_averted": "26D(5)(a)",
    "pdpa_protected": "26D(5)(b)",
    "pdpa_forbidden": "26D(6)",
    "pdpa_waived": "26D(7)",
}


@pytest.mark.parametrize("condition", CONDITIONS)
def test_four_reasons_not_to_tell_them_each_with_a_second_person(db_session, monkeypatch, condition):
    user, incident = _breach(db_session, monkeypatch)
    check = _claim(db_session, incident, user, condition)
    assert CONDITIONS[condition] in check.summary and check.payload["frameworks"] == ["pdpa"]
    assert _owed(incident) == [NOTICE]  # still owed while it waits
    with pytest.raises(approval_service.ApprovalNotAllowed):
        approval_service.approve(db_session, check, actor=user)
    _agree(db_session, incident)
    assert _owed(incident) == []


def test_a_notice_that_is_forbidden_is_not_offered(db_session, monkeypatch):
    """Section 26D(6): "must not notify". After the other three it is only not needed."""
    user, incident = _breach(db_session, monkeypatch)
    run = incident_service.latest_confirmed_run(incident)
    _claim(db_session, incident, user, "pdpa_forbidden")
    assert NOTICE in duty_service.available_stages(incident, run)["pdpa"]  # nobody has agreed yet
    _agree(db_session, incident)
    assert duty_service.available_stages(incident, run)["pdpa"] == [NOTIFICATION]


def test_each_law_has_its_own_reasons(db_session, monkeypatch):
    assert set(individuals_service.conditions("pdpa")) == set(CONDITIONS)
    assert not set(individuals_service.conditions("gdpr")) & set(CONDITIONS)
    user, incident = _breach(db_session, monkeypatch)
    with pytest.raises(individuals_service.ExemptionError, match="Choose one"):
        _claim(db_session, incident, user, "disproportionate")


def test_there_is_nothing_to_except_when_only_the_number_counts(db_session, monkeypatch):
    user, incident = _breach(db_session, monkeypatch, MANY)
    with pytest.raises(individuals_service.ExemptionError, match="significant harm"):
        _claim(db_session, incident, user, "pdpa_waived")


# --- the page, start to finish --------------------------------------------------------


def test_from_the_alert_to_closing(app_client):
    headers = bearer(app_client, "compliance")
    incident_id = _by_api(app_client, {**ONE_CLIENT, **TEXTS})
    classify_and_confirm(app_client, incident_id, headers)
    page = _page(app_client, incident_id, "compliance")
    for said in (
        "Draft the commission notification",
        "Draft the notice to the people affected",
        "eservice.pdpc.gov.sg/case/db",
        "Which condition of PDPA section 26D is met?",
        "PDPA section 26D(7)",
    ):
        assert said in page
    # The form to change the kind of organisation has every country's laws.
    assert "GDPR" not in page[: page.index('id="profile"')]

    close = f"/api/incidents/{incident_id}/close"
    assert app_client.post(close, json={"root_cause": "human_error"}, headers=headers).status_code == 409
    for stage in (NOTIFICATION, NOTICE):
        resp = app_client.post(
            f"/api/incidents/{incident_id}/drafts",
            json={"framework": "pdpa", "stage": stage},
            headers=headers,
        )
        assert resp.status_code == 201, resp.text
        send_draft(app_client, incident_id, resp.json()["id"], headers)
    approve_checks(app_client, incident_id)
    resp = app_client.post(close, json={"root_cause": "human_error"}, headers=headers)
    assert resp.status_code == 200, resp.text


def test_the_page_lists_what_is_missing_in_its_own_words(db_session, monkeypatch):
    _, incident = _breach(db_session, monkeypatch, {INVOLVED: True, INSIDE: False, PEOPLE: 3})
    step = next_step_service.for_incident(incident, hour(3), incident.regulatory_profile, _config(db_session))
    (gap,) = [gap for gap in step.missing if "decide PDPA" in gap.text]
    assert "official list" in gap.text and "harm" in gap.text and "GDPR" not in gap.text


# --- the breach register ---------------------------------------------------------------


def _export(client) -> str:
    resp = client.get("/breaches/export?fmt=docx")
    assert resp.status_code == 200, resp.text
    return "\n".join(p.text for p in Document(io.BytesIO(resp.content)).paragraphs)


def test_the_register_keeps_how_each_breach_was_assessed(app_client):
    """Guidelines 20.5: document all steps taken in assessing the breach."""
    headers = bearer(app_client, "compliance")
    incident_id = _by_api(app_client, SMALL, entity_name="Merlion Pte Ltd")
    classify_and_confirm(app_client, incident_id, headers)
    approve_checks(app_client, incident_id)
    resp = app_client.patch(f"/api/incidents/{incident_id}/facts", json={"facts": MANY}, headers=headers)
    assert resp.status_code == 200, resp.text
    classify_and_confirm(app_client, incident_id, headers)

    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    page = app_client.get("/breaches").text
    assert "Client file sent to a stranger" in page and "Must be reported" in page
    assert "GDPR" not in page and "paragraph 20.5" in page
    assert "Not reported yet, due" in page and "People not told yet" not in page

    text = _export(app_client)
    first, second = text.index("no report needed"), text.index("must be reported")
    assert first < second and "GDPR" not in text
    for said in (
        "Only inside the organisation: no",
        "Something on the official list: no",
        "Other significant harm likely: no",
        "People affected: 500",
    ):
        assert said in text


@pytest.mark.parametrize(
    ("facts", "why"),
    [
        ({**ONE_CLIENT, INSIDE: True}, "it stayed inside the organisation"),
        (SMALL, "fewer than 500 people and no significant harm likely"),
    ],
)
def test_the_register_says_why_no_report_was_needed(db_session, monkeypatch, facts, why):
    _, incident = _breach(db_session, monkeypatch, facts)
    (entry,) = breach_service.register(db_session).breaches
    assert entry.incident is incident and entry.decision == f"No report needed: {why}"


def test_the_register_shows_who_was_told_and_why_not(db_session, monkeypatch):
    user, incident = _breach(db_session, monkeypatch)
    _send(db_session, incident, user, at=hour(90))
    _claim(db_session, incident, user, "pdpa_protected")
    _agree(db_session, incident)
    (entry,) = breach_service.register(db_session).breaches
    assert entry.reported_at == hour(90) and entry.late
    assert entry.not_told and WHY in entry.not_told and not entry.must_tell


# --- elsewhere --------------------------------------------------------------------------


def test_the_mas_form_suggests_the_pdpc_as_a_body_notified(db_session, monkeypatch):
    user, incident = _breach(db_session, monkeypatch, {**OUTAGE, **ONE_CLIENT}, firm="sg_bank")
    run = incident_service.latest_confirmed_run(incident)

    def bodies():
        return FORM.entries(incident, run, _config(db_session), "mas_final")["bodies"].text

    assert bodies() is None
    _send(db_session, incident, user)
    assert bodies() == "Personal Data Protection Commission (PDPC), 5 Oct 2026, 2:00 PM (Singapore time)"


def test_erasing_names_the_pdpa(app_client):
    """Section 25. The PDPA gives no right to have data erased, so that reason is not offered."""
    incident_id = _by_api(app_client, ONE_CLIENT)
    bases = erasure_service.bases({"entity_type": "sg_other"})
    assert set(bases) == {"retention_ended", "entered_by_mistake"}
    assert all("PDPA section 25" in basis.legal_basis for basis in bases.values())
    assert (
        "GDPR" in erasure_service.bases({"entity_type": "credit_institution"})["retention_ended"].legal_basis
    )
    resp = app_client.post(
        f"/api/incidents/{incident_id}/erasure",
        json={"basis": "erasure_request", "note": "The client asked us to erase it."},
        headers=bearer(app_client, "compliance"),
    )
    assert resp.status_code == 422 and "erasure_request" in resp.text


@pytest.mark.parametrize("firm", ["sg_bank", "sg_other"])
def test_the_printable_forms_include_the_notification(db_session, firm):
    _started(db_session, firm=firm)
    pack = fallback_service.pack_text(_config(db_session), now=hour(0))
    form = pack[pack.index("# Notification of a Data Breach") :]
    assert "3 calendar days after the day" in form and "If It Is Late" in form
    assert "PLACEHOLDER" not in pack and "GDPR" not in pack


def test_the_rules_page_lists_it(db_session):
    _started(db_session, firm="sg_other")
    (law,) = [law for law in rules_service.overview(db_session, _config(db_session)) if law.applies]
    assert law.regime == "pdpa" and {v.what for v in law.versions} >= {"When to report", "Time limits"}
    assert any("significant harm" in v.detail for v in law.versions)
    assert all(
        url.startswith(("https://sso.agc.gov.sg/", "https://www.pdpc.gov.sg/")) for _, url in law.sources
    )


def test_what_was_decided_about_an_erased_breach_stays(db_session, monkeypatch):
    user, incident = _breach(db_session, monkeypatch, {**SMALL, **TEXTS})
    _agree(db_session, incident)
    incident_service.close_incident(db_session, incident, actor=user, root_cause="human_error")
    erasure = erasure_service.request_incident_erasure(
        db_session, incident, basis="entered_by_mistake", note="Entered twice by mistake.", actor=user
    )
    approval_service.approve(db_session, erasure, actor=_other(db_session))
    kept = db_session.get(Incident, incident.id).facts
    assert kept[PEOPLE] == 499 and kept[INSIDE] is False and not set(TEXTS) & set(kept)


def test_thirty_days_are_counted_in_singapore():
    """Found at 00:30 on 6 October in Singapore, still the 5th in UTC."""
    assert pdpa.decide_by(DETECTED + timedelta(hours=14, minutes=30)) == date(2026, 11, 5)
