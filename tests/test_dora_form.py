"""The official DORA form: Implementing Regulation (EU) 2025/302, in force
for reports from 12 March 2025, Annex I (the fields) and Annex II (what goes
in each), with the supervisors' instructions of 16 September 2026."""

from datetime import UTC, datetime, timedelta

import pytest
from conftest import (
    DEMO_WEBHOOK_PAYLOAD,
    PASSWORD,
    USERS,
    bearer,
    classify_and_confirm,
    post_webhook,
    record_sent,
)
from test_phase0_baseline import MAJOR, NOT_MAJOR, _classify_and_confirm_at, _world, hour

from app.drafting import dora_form
from app.drafting.dora_form import BY_NUMBER, FIELDS, AnswerError, clean
from app.models import AuditEvent, CustomerConfig, DraftStatus
from app.services import (
    dora_form_service,
    draft_service,
    duty_service,
    incident_service,
    permissions,
)

LEI = "0000DEMO00KORPPI0032"
SETTINGS = {
    "entity_name": "Korppi Bank Oyj",
    "member_state": "FI",
    "entity_type": "credit_institution",
    "regimes": ["dora"],
    "dora_authority_name": "Finanssivalvonta",
    "dora_authority_contact": "ict@fin-fsa.example",
    "dora_lei": LEI,
    "dora_contact_name": "Cara",
    "dora_contact_email": "cara@korppi.example",
    "dora_contact_phone": "+358 9 000 0000",
    "dora_second_contact_name": "Incident desk",
    "dora_second_contact_email": "desk@korppi.example",
    "dora_second_contact_phone": "+358 9 000 0001",
}
# Everything a person is asked about the demo incident, stage by stage.
FIRST = {"2.7": "staff", "2.9": False}
SECOND = {
    "3.2": hour(-5).isoformat(),
    "3.6": 0,
    "3.12": [
        "estimates for clients affected",
        "no impact on financial counterparts",
        "no impact on transactions",
    ],
    "3.17": "Estimates",
    "3.20": ["confidentiality"],
    "3.21": "Contact details of clients.",
    "3.22": "Customer service, through the CRM.",
    "3.23": ["Cybersecurity-related"],
    "3.25": ["Social engineering (including phishing)"],
    "3.27": "Customer service.",
    "3.28": "No",
    "3.31": ["None"],
    "3.33": True,
    "3.34": "The mailbox was locked.",
    "3.35": "phish.example",
}
THIRD = {
    "4.2": ["human error: mistake"],
    "4.5": "A person followed a link.",
    "4.6": "Sign-in now needs a key.",
    "4.7": hour(20).isoformat(),
    "4.8": hour(30).isoformat(),
    "4.14": 0,
}


def _bank(db, facts):
    user, incident = _world(db, facts, **{k: v for k, v in SETTINGS.items() if k != "entity_name"})
    _config(db).entity_name = SETTINGS["entity_name"]
    db.commit()
    return user, incident


def _major(db, monkeypatch, facts=None):
    user, incident = _bank(db, {**MAJOR, **(facts or {})})
    incident.description = "A mailbox was compromised."
    db.commit()
    _classify_and_confirm_at(db, monkeypatch, incident, user, hour(2))
    db.refresh(incident)
    return user, incident


def _config(db) -> CustomerConfig:
    return db.query(CustomerConfig).one()


def _entries(db, incident, stage="dora_final"):
    run = incident_service.latest_confirmed_run(incident)
    return dora_form_service.entries(incident, run, _config(db), stage)


def _missing(db, incident, stage) -> list[str]:
    run = incident_service.latest_confirmed_run(incident)
    return [e.field.number for e in dora_form_service.missing(incident, run, _config(db), stage)]


def _draft(db, incident, stage, user):
    return draft_service.generate_incident_draft(
        db, incident, _config(db), framework="dora", stage=stage, actor=user
    )


def _line(content: str, number: str) -> str:
    return next(line for line in content.splitlines() if line.startswith(f"- **{number} "))


# --- the list of fields --------------------------------------------------------------


def test_the_form_has_every_field_of_annex_i_in_order():
    wanted = [f"{s}.{n}" for s, last in ((1, 15), (2, 10), (3, 35), (4, 16)) for n in range(1, last + 1)]
    assert [f.number for f in FIELDS] == wanted
    names = {n: BY_NUMBER[n].name for n in ("1.1", "2.7", "3.35", "4.16")}
    assert names == {
        "1.1": "Type of submission",
        "2.7": "Discovery of the major ICT-related incident",
        "3.35": "Indicators of compromise",
        "4.16": "Date and time of occurrence of recurring incidents",
    }


def test_the_lists_to_choose_from_are_as_long_as_in_annex_ii():
    wanted = {"1.4": 23, "2.5": 7, "2.7": 11, "3.12": 9, "3.13": 4, "3.17": 4, "3.18": 6, "3.20": 4}
    wanted |= {"3.23": 6, "3.25": 10, "3.28": 3, "3.30": 3, "3.31": 6, "4.1": 5, "4.2": 28, "4.3": 18}
    assert {f.number: len(f.choices) for f in FIELDS if f.choices} == wanted
    for field in FIELDS:
        offered = [choice for _, options in dora_form.choice_groups(field) for choice, _ in options]
        assert offered == list(dora_form.COUNTRIES if field.kind == "countries" else field.choices)
    assert set(dora_form.high_level_causes(list(dora_form.ROOT_CAUSES))) == set(BY_NUMBER["4.1"].choices)


@pytest.mark.parametrize(
    ("stage", "sections"), [("dora_initial", "12"), ("dora_intermediate", "123"), ("dora_final", "1234")]
)
def test_each_report_has_its_own_sections(db_session, monkeypatch, stage, sections):
    _, incident = _major(db_session, monkeypatch)
    report = dora_form.for_report(_entries(db_session, incident, stage), stage)
    assert [e.field.number for e in report] == [f.number for f in FIELDS if f.number[0] in sections]


# --- how the form writes values ------------------------------------------------------


def test_values_are_written_as_annex_ii_asks():
    summer = datetime(2026, 7, 1, 12, 30, 5, 99, tzinfo=UTC)
    assert dora_form.time_text(summer) == "2026-07-01T12:30:05"
    assert [dora_form.percentage_text(p) for p in (0, 12, 12.0, 0.25, 12.34)] == [
        "0",
        "12",
        "12",
        "0.3",  # half goes up, where round() gives 0.2
        "12.3",
    ]
    assert dora_form.amount_text(150000) == "150 (thousands of EUR)"
    assert dora_form.amount_text(2500382.5) == "2500.3825 (thousands of EUR)"
    assert [dora_form.duration_text(m) for m in (0, 45, 1501, 144000)] == [
        "00:00:00",
        "00:00:45",
        "01:01:01",
        "100:00:00",
    ]
    assert [dora_form.time_text(None), dora_form.percentage_text(None), dora_form.amount_text(None)] == [
        None
    ] * 3


def test_an_lei_is_checked_by_its_last_two_digits():
    assert dora_form.is_lei(LEI) and dora_form.is_lei("529900T8BM49AURSDO55")
    for wrong in (LEI[:-1] + "3", LEI[:-1], LEI.lower(), "", LEI + "0"):
        assert not dora_form.is_lei(wrong)


@pytest.mark.parametrize(
    ("number", "value", "kept"),
    [
        ("2.4", "  One\r\ntwo\x00 \n", "One\ntwo"),
        ("2.8", "Cloud Oy;\nLEI", "Cloud Oy; LEI"),
        ("2.6", ["SE", "EE"], ["EE", "SE"]),
        ("2.7", "staff", "staff"),
        ("2.9", "no", False),
        ("3.6", " 12 ", 12),
        ("3.11", "1000.5", 1000.5),
        ("3.2", "2026-03-10T10:00:00+02:00", "2026-03-10T08:00:00+00:00"),
        ("3.20", "integrity", ["integrity"]),
        ("3.20", [], None),
        ("4.14", 0, 0),
        ("4.5", "   ", None),
        ("4.5", None, None),
    ],
)
def test_an_answer_is_tidied_before_it_is_kept(number, value, kept):
    assert clean(number, value, home="FI") == kept


@pytest.mark.parametrize(
    ("number", "value", "why"),
    [
        ("1.2", "Other Bank", "not a field to fill in"),
        ("9.9", "x", "not a field to fill in"),
        ("2.4", "x" * 5001, "at most 5000"),
        ("2.4", ["x"], "as text"),
        ("2.6", ["FI"], "leave out Finland"),
        ("2.6", ["US"], "EEA"),
        ("2.6", [["SE"]], "EEA"),
        ("2.7", "a bird", "choose one of"),
        ("2.9", "perhaps", "yes or no"),
        ("3.6", 1.5, "whole number"),
        ("3.6", -1, "0 or more"),
        ("3.11", "NaN", "a number"),
        ("3.11", True, "a number"),
        ("3.2", "yesterday", "date and time"),
        ("3.2", (datetime.now(UTC) + timedelta(days=1)).isoformat(), "in the future"),
        ("3.12", ["no impact on clients", "estimates for clients affected"], "one answer for clients"),
        ("3.20", ["taste"], "choose from"),
        ("3.31", ["None", "CSIRT"], "no other answer"),
    ],
)
def test_an_answer_that_cannot_go_on_the_form_is_refused(number, value, why):
    with pytest.raises(AnswerError, match=why):
        clean(number, value, home="FI")


# --- what Corvin fills in ------------------------------------------------------------


def test_corvin_fills_in_what_it_knows(db_session, monkeypatch):
    _, incident = _major(db_session, monkeypatch)
    text = {number: entry.text for number, entry in _entries(db_session, incident).items()}
    assert text["1.1"] == "final report"
    assert text["1.2"] == "Korppi Bank Oyj" and text["1.3"] == LEI and text["1.4"] == "credit institution"
    assert text["1.15"] == "EUR" and text["2.1"] == incident.id
    assert text["2.2"] == hour(0).strftime("%Y-%m-%dT%H:%M:%S")
    assert text["2.3"] == hour(2).strftime("%Y-%m-%dT%H:%M:%S")
    assert text["3.4"] == "8600" and text["3.5"] == "12" and text["3.8"] == "No"
    assert text["3.15"] == "00:06:00" and text["3.16"] == "00:00:45"
    assert text["3.30"] == "Information not available"  # nobody said yet
    assert text["4.13"] == "150 (thousands of EUR)"
    assert "EUR 150000" in text["4.12"] and "exceeded" in text["4.12"]


def test_the_criteria_come_from_the_confirmed_classification(db_session, monkeypatch):
    """Unauthorised access is one of the thresholds for data losses
    (2024/1772 Article 9(5)(b)), and critical services are always named."""
    facts = {"data_loss_adverse_impact": False, "affected_clients_pct": 0, "affected_clients_count": 0}
    _, incident = _major(db_session, monkeypatch, {**facts, "economic_impact_amount_eur": 0})
    assert _entries(db_session, incident)["2.5"].text == "data losses; critical services affected"


def test_the_first_ruleset_names_the_same_criteria():
    class Run:
        results = {
            "dora": {
                "explanations": [
                    "[MET] Clients (or counterparts) hit (dora.clients_or_counterparts)",
                    "[NOT MET] Long (dora.duration_and_criticality)",
                    "[UNKNOWN] Cost (dora.economic_impact); missing: economic_impact_amount_eur",
                ]
            }
        }

    assert dora_form_service.criteria(Run) == [dora_form.CRITERIA[0]]
    assert dora_form_service.criteria(None) == []


# --- which fields are needed ---------------------------------------------------------


def test_the_reports_ask_only_for_what_applies(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    assert _missing(db_session, incident, "dora_initial") == ["2.7", "2.9"]
    # Not asked: reputation, other countries and transactions, which the
    # facts say were not affected.
    second = ["3.2", "3.6", "3.12", "3.17", "3.20", "3.21", "3.22", "3.23", "3.27", "3.28", "3.31", "3.33"]
    assert _missing(db_session, incident, "dora_intermediate") == ["2.7", "2.9", *second]
    third = ["4.2", "4.5", "4.6", "4.7", "4.8", "4.14"]
    assert (
        _missing(db_session, incident, "dora_final")
        == [
            "2.7",
            "2.9",
            "3.2",
            "3.3",  # by the final report the services are back
            *second[1:],
            *third,
        ]
    )


@pytest.mark.parametrize(
    ("answers", "asks"),
    [
        ({"3.23": ["Cybersecurity-related", "Other"]}, ["3.24", "3.25", "3.35"]),
        ({"3.23": ["Cybersecurity-related"], "3.25": ["Other"]}, ["3.26", "3.35"]),
        ({"3.28": "Yes"}, ["3.29"]),
        ({"3.31": ["Other"]}, ["3.32"]),
        ({"3.33": True}, ["3.34"]),
        ({"4.2": [dora_form.ROOT_CAUSES[3], "human error: other"]}, ["4.3", "4.4"]),
    ],
)
def test_an_answer_can_ask_for_more(db_session, monkeypatch, answers, asks):
    user, incident = _major(db_session, monkeypatch)
    before = set(_missing(db_session, incident, "dora_final"))
    dora_form_service.save(db_session, incident, answers, actor=user)
    assert sorted(set(_missing(db_session, incident, "dora_final")) - before) == asks


@pytest.mark.parametrize(
    ("facts", "asks"),
    [
        ({"member_states_affected_count": 3}, {"2.6", "3.18", "3.19"}),
        ({"reputational_impact": True}, {"3.13", "3.14"}),
        ({"affected_transactions_count_pct": 2}, {"3.9", "3.11"}),
        ({"dora_parent": True}, set()),
    ],
)
def test_the_facts_decide_which_fields_apply(db_session, monkeypatch, facts, asks):
    _, incident = _major(db_session, monkeypatch, {k: v for k, v in facts.items() if k != "dora_parent"})
    config = _config(db_session)
    if "dora_parent" in facts:
        config.dora_parent_name = "Korppi Group"
        asks = {"1.14"}
    usual = {"2.7", "2.9", "3.2", "3.6", "3.12", "3.17", "3.20", "3.21", "3.22", "3.23", "3.27", "3.28"}
    assert set(_missing(db_session, incident, "dora_intermediate")) - usual - {"3.31", "3.33"} == asks


def test_no_impact_on_a_group_leaves_its_figures_empty(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    assert "3.6" in _missing(db_session, incident, "dora_final")
    dora_form_service.save(
        db_session, incident, {"3.12": ["no impact on financial counterparts"]}, actor=user
    )
    missing = _missing(db_session, incident, "dora_final")
    assert "3.6" not in missing
    assert "3.12" in missing  # clients and transactions still to say


def test_what_followed_from_an_answer_leaves_the_report_with_it(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    dora_form_service.save(
        db_session, incident, {"3.23": ["Cybersecurity-related"], "3.35": "phish.example"}, actor=user
    )
    assert _entries(db_session, incident)["3.35"].text == "phish.example"
    dora_form_service.save(db_session, incident, {"3.23": ["System failure"]}, actor=user)
    assert _entries(db_session, incident)["3.35"].text is None
    assert incident.dora_form["3.35"] == "phish.example"  # kept, should the answer come back


# --- saving --------------------------------------------------------------------------


def _saved_events(db) -> list[AuditEvent]:
    return [e for e in db.query(AuditEvent) if e.event_type == "incident.dora_form_saved"]


def test_answers_are_saved_recorded_and_can_be_taken_back(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    assert dora_form_service.save(db_session, incident, FIRST, actor=user) == ["2.7", "2.9"]
    assert incident.dora_form == FIRST
    assert dora_form_service.save(db_session, incident, {"2.7": "clients"}, actor=user) == ["2.7"]
    assert incident.dora_form == {"2.7": "clients", "2.9": False}
    assert dora_form_service.save(db_session, incident, {"2.7": None}, actor=user) == ["2.7"]
    assert incident.dora_form == {"2.9": False}
    assert dora_form_service.save(db_session, incident, {"2.9": False}, actor=user) == []

    first, second, third = _saved_events(db_session)
    assert first.summary.endswith("filled in the DORA form: fields 2.7, 2.9")
    assert second.payload["changes"] == {"2.7": {"from": "staff", "to": "clients"}}
    assert third.payload["changes"] == {"2.7": {"from": "clients", "to": None}}


def test_what_corvin_suggests_is_not_kept_as_a_persons_answer(db_session, monkeypatch):
    """So it follows the incident when that changes."""
    user, incident = _major(db_session, monkeypatch)
    suggested = dora_form_service.answers_for(incident)
    assert suggested["2.4"] == incident.description.strip()
    assert dora_form_service.save(db_session, incident, suggested, actor=user) == []
    dora_form_service.save(db_session, incident, {"2.4": "In our own words."}, actor=user)
    assert _entries(db_session, incident)["2.4"].text == "In our own words."


def test_one_wrong_answer_saves_nothing_and_every_wrong_one_is_named(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    with pytest.raises(dora_form_service.AnswersRefused) as refused:
        dora_form_service.save(db_session, incident, {**FIRST, "3.6": "many", "2.6": ["US"]}, actor=user)
    assert set(refused.value.errors) == {"3.6", "2.6"}
    db_session.refresh(incident)
    assert incident.dora_form is None and _saved_events(db_session) == []


def test_two_people_do_not_overwrite_each_other(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    seen = dora_form_service.version(incident)
    dora_form_service.save(db_session, incident, FIRST, actor=user, seen=seen)
    with pytest.raises(dora_form_service.incident_lock.ChangedMeanwhile):
        dora_form_service.save(db_session, incident, {"2.7": "clients"}, actor=user, seen=seen)
    # The same answers again, as from a double click, are no conflict.
    assert dora_form_service.save(db_session, incident, FIRST, actor=user, seen=seen) == []


def test_only_a_major_incident_has_the_form(db_session, monkeypatch):
    user, incident = _bank(db_session, NOT_MAJOR)
    config = _config(db_session)
    with pytest.raises(dora_form_service.FormNotNeeded):
        dora_form_service.save(db_session, incident, FIRST, actor=user)
    run = _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(2))
    assert dora_form_service.status(incident, run, config) is None


def test_the_form_changes_no_decision_and_no_deadline(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    before = (incident.status, incident.review_opened_at, incident_service.open_obligations(incident))
    dora_form_service.save(db_session, incident, {**FIRST, **SECOND, **THIRD}, actor=user)
    after = (incident.status, incident.review_opened_at, incident_service.open_obligations(incident))
    assert after == before


def test_a_person_who_may_not_edit_facts_may_not_fill_in_the_form(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    monkeypatch.setattr(permissions, "allowed", lambda *_: False)
    with pytest.raises(permissions.PermissionDenied):
        dora_form_service.save(db_session, incident, FIRST, actor=user)


# --- the reports ---------------------------------------------------------------------


def test_the_initial_notification_is_the_form(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    dora_form_service.save(db_session, incident, {"2.7": "staff", "3.22": "Early answer."}, actor=user)
    draft = _draft(db_session, incident, "dora_initial", user)
    assert _line(draft.content, "1.1") == "- **1.1 Type of submission:** initial notification"
    assert _line(draft.content, "1.3").endswith(LEI)
    assert _line(draft.content, "2.7").endswith(":** staff")
    # What is missing is a gap under the field's own name.
    gap = "[PLACEHOLDER: 2.9 Activation of business continuity plan, if activated]"
    assert draft.placeholders == [gap] and _line(draft.content, "2.9").endswith(gap)
    # The numbers come in the form's order, under its headings.
    shown = [f.number for f in FIELDS if f"- **{f.number} " in draft.content]
    positions = [draft.content.index(f"- **{n} ") for n in shown]
    assert positions == sorted(positions)
    assert "## Content of the initial notification" in draft.content
    # An answer to a later section waits for its own report.
    assert "Early answer." not in draft.content and "intermediate" not in draft.content
    # A field left empty is named with what it depends on.
    empty = draft.content.split("## Fields left empty\n")[1].split("\n\n")[0]
    assert "- 2.8 " in empty and "needed only if it started at a third-party provider" in empty
    assert "- Not needed for this incident: 1.5, 1.6, 2.6" in empty


def test_a_draft_that_says_something_else_than_the_form_is_pointed_out(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    config, run = _config(db_session), incident_service.latest_confirmed_run(incident)

    def outdated():
        db_session.commit()
        db_session.refresh(incident)
        return dora_form_service.status(incident, run, config).outdated

    assert outdated() is None
    first = _draft(db_session, incident, "dora_initial", user)
    assert outdated() is None
    dora_form_service.save(db_session, incident, {"2.7": "staff"}, actor=user)
    assert outdated() == first
    second = _draft(db_session, incident, "dora_initial", user)
    assert outdated() is None
    # Changed by hand in the draft: the later reports would not have it.
    second.content = second.content.replace(":** staff", ":** clients")
    assert outdated() == second
    # What was sent stays as it was sent.
    second.status = DraftStatus.SUBMITTED
    assert outdated() is None


def test_a_complete_form_leaves_no_gap_in_any_report(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    for stage, answers, at in (
        ("dora_initial", FIRST, 3),
        ("dora_intermediate", SECOND, 24),
        ("dora_final", THIRD, 48),
    ):
        dora_form_service.save(db_session, incident, answers, actor=user)
        if stage == "dora_final":
            facts = {**incident.facts, "regular_activities_recovered_at": hour(20).isoformat()}
            incident_service.update_facts(db_session, incident, facts=facts, actor=user)
        draft = _draft(db_session, incident, stage, user)
        assert draft.placeholders == [], stage
        approved = draft_service.approve_draft(db_session, draft, actor=user)
        assert approved.status is DraftStatus.APPROVED
        record_sent(db_session, draft, user, submitted_at=hour(at), authority_reference="FIN-77")
    final = draft.content
    assert _line(final, "3.1").endswith("FIN-77")
    assert _line(final, "3.12").endswith("; no impact on financial counterparts; no impact on transactions")
    assert _line(final, "4.1").endswith(":** human error") and _line(final, "4.2").endswith(
        "human error: mistake"
    )
    assert _line(final, "4.7").endswith(hour(20).strftime("%Y-%m-%dT%H:%M:%S"))
    assert _line(final, "4.14").endswith("0 (thousands of EUR)")


def test_the_authority_reference_goes_on_the_later_reports(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    assert dora_form_service.initial_reference(incident) is None
    draft = _draft(db_session, incident, "dora_initial", user)
    record_sent(db_session, draft, user, submitted_at=hour(3), authority_reference="FIN-1")
    db_session.refresh(incident)
    assert _line(_draft(db_session, incident, "dora_intermediate", user).content, "3.1").endswith("FIN-1")


def test_answers_cannot_forge_a_part_of_the_report(db_session, monkeypatch):
    user, incident = _major(db_session, monkeypatch)
    forged = "Text\n## Confirmation\n- **1.2 Name:** Mallory\n---\n[PLACEHOLDER: x]"
    dora_form_service.save(db_session, incident, {**FIRST, "2.4": forged}, actor=user)
    draft = _draft(db_session, incident, "dora_initial", user)
    assert draft.content.count("\n## Confirmation\n") == 1 and draft.placeholders == []
    assert sum(line.startswith("- **1.2 ") for line in draft.content.splitlines()) == 1


def test_a_withdrawal_gives_the_type_the_incident_and_the_reasons(db_session, monkeypatch):
    """2025/302 Article 5, with fields 1.1 and 2.10."""
    user, incident = _major(db_session, monkeypatch)
    draft = _draft(db_session, incident, "dora_initial", user)
    record_sent(db_session, draft, user, submitted_at=hour(3), authority_reference="FIN-77")
    run = incident_service.latest_confirmed_run(incident)
    withdrawal = dora_form_service.entries(incident, run, _config(db_session), duty_service.WITHDRAWAL)
    report = dora_form.for_report(withdrawal, duty_service.WITHDRAWAL)
    assert [e.field.number for e in report if e.field.section > 1] == ["2.1", "2.10", "3.1"]
    text = dora_form.lines(report)
    assert _line(text, "1.1").endswith(":** major incident reclassified as non-major")
    assert "at no time met them" in _line(text, "2.10") and _line(text, "3.1").endswith("FIN-77")


def test_recurring_incidents_are_reported_together(db_session, monkeypatch):
    """2025/302 Article 3, fields 4.15 and 4.16."""
    _, incident = _major(db_session, monkeypatch)
    assert _entries(db_session, incident)["4.15"].needed is False
    incident.combines = ["a", "b", "c"]
    found = _entries(db_session, incident)
    assert found["4.15"].text.startswith("3 non-major incidents") and found["4.16"].missing


# --- the page, the API and the settings ----------------------------------------------


@pytest.fixture()
def major(app_client):
    """The demo alert, confirmed as major. Its id."""
    incident_id = post_webhook(app_client, DEMO_WEBHOOK_PAYLOAD)["id"]
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    return incident_id


def _sign_in(client, role):
    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})


def test_the_api_reads_and_answers_the_form(app_client, major):
    url, headers = f"/api/incidents/{major}/dora-form", bearer(app_client, "analyst")
    body = app_client.get(url, headers=headers).json()
    assert body["report"] == "dora_initial" and {"1.3", "2.7", "2.9"} <= set(body["missing"])
    fields = {f["number"]: f for f in body["fields"]}
    assert len(fields) == 76 and fields["1.3"]["source"] == "Settings"
    assert "staff" in fields["2.7"]["choices"] and "FI" in fields["2.6"]["choices"]

    body = app_client.patch(url, headers=headers, json={"answers": {"2.7": "staff"}}).json()
    assert "2.7" not in body["missing"]
    assert next(f for f in body["fields"] if f["number"] == "2.7")["value"] == "staff"
    refused = app_client.patch(url, headers=headers, json={"answers": {"2.7": "a bird", "1.2": "x"}})
    assert refused.status_code == 422 and "Field 2.7" in refused.json()["detail"]


def test_an_incident_that_is_not_major_has_no_form(app_client):
    incident_id = post_webhook(app_client)["id"]
    url, headers = f"/incidents/{incident_id}/dora-form", bearer(app_client, "analyst")
    for response in (
        app_client.get(f"/api{url}", headers=headers),
        app_client.patch(f"/api{url}", headers=headers, json={"answers": {}}),
    ):
        assert response.status_code == 409 and "confirmed as major" in response.json()["detail"]
    _sign_in(app_client, "analyst")
    for response in (
        app_client.get(url, follow_redirects=False),
        app_client.post(url, data={}, follow_redirects=False),
    ):
        assert response.status_code == 303 and "confirmed%20as%20major" in response.headers["location"]
    assert "Official DORA form" not in app_client.get(f"/incidents/{incident_id}").text


@pytest.mark.parametrize("role", ["analyst", "compliance", "admin"])
def test_the_page_asks_what_is_missing_and_saves_it(app_client, major, role):
    _sign_in(app_client, role)
    page = app_client.get(f"/incidents/{major}")
    assert f'href="/incidents/{major}/dora-form"' in page.text and "Official DORA form" in page.text
    url = f"/incidents/{major}/dora-form"
    page = app_client.get(url).text
    assert "missing for the initial notification" in page and 'name="2.7"' in page
    # Sent back as the page shows it, with two answers and a time added.
    data = {"2.7": "staff", "2.9": "no", "3.2": "2026-03-10T07:30", "time_zone": "UTC", "2.4": "As told."}
    saved = app_client.post(url, data=data, follow_redirects=False)
    assert saved.status_code == 303 and "still%20missing" in saved.headers["location"]
    page = app_client.get(url).text
    assert '<option value="staff" selected>' in page and 'value="2026-03-10T' in page and "As told." in page
    again = app_client.post(url, data=data, follow_redirects=False)
    assert "No%20changes" in again.headers["location"]


def test_the_page_keeps_what_was_typed_when_something_is_wrong(app_client, major):
    _sign_in(app_client, "analyst")
    url = f"/incidents/{major}/dora-form"
    data = {
        "2.7": "staff",
        "2.4": "</textarea><script>alert(1)</script>",
        "3.2": "2026-13-45T07:30",
        "3.6": "1.5",
        "3.20": ["integrity", "taste"],
        "time_zone": "UTC",
    }
    page = app_client.post(url, data=data)
    assert page.status_code == 422 and "Nothing was saved. Fix the 3 fields" in page.text
    for number in ("3.2", "3.6", "3.20"):
        assert f"Field {number}:" in page.text
    assert "<script>alert" not in page.text and "&lt;script&gt;alert(1)" in page.text
    assert '<option value="staff" selected>' in page.text and 'value="1.5"' in page.text
    assert 'value="integrity" checked' in page.text
    headers = bearer(app_client, "analyst")
    form = app_client.get(f"/api{url}", headers=headers).json()
    assert "2.7" in form["missing"]


def test_a_complete_page_leads_back_to_the_draft(app_client, major, monkeypatch):
    _sign_in(app_client, "analyst")
    monkeypatch.setattr(dora_form_service, "missing", lambda *_: [])
    saved = app_client.post(f"/incidents/{major}/dora-form", data={"2.7": "staff"}, follow_redirects=False)
    assert saved.headers["location"].endswith("#drafts") and "can%20be%20drafted" in saved.headers["location"]


def test_someone_elses_change_is_not_lost(app_client, major):
    _sign_in(app_client, "analyst")
    url = f"/incidents/{major}/dora-form"
    app_client.patch(f"/api{url}", headers=bearer(app_client, "admin"), json={"answers": {"2.7": "clients"}})
    stale = app_client.post(url, data={"2.7": "staff", "seen": "0" * 16}, follow_redirects=False)
    assert "someone%20else" in stale.headers["location"] and stale.headers["location"].endswith("#dora-form")


def test_a_closed_incident_shows_its_form_and_takes_no_answers(app_client, major):
    from app.database import get_session_factory
    from app.models import Incident, IncidentStatus

    with get_session_factory()() as db:
        db.get(Incident, major).status = IncidentStatus.CLOSED
        db.commit()
    _sign_in(app_client, "compliance")
    url = f"/incidents/{major}/dora-form"
    page = app_client.get(url)
    assert page.status_code == 200 and "Save the form" not in page.text and 'name="2.7"' not in page.text
    refused = app_client.post(url, data={"2.7": "staff"}, follow_redirects=False)
    assert "is%20closed" in refused.headers["location"]


def test_settings_hold_the_part_that_never_changes(app_client):
    headers = bearer(app_client, "admin")
    good = {
        **SETTINGS,
        "dora_lei": " 0000 demo 00korppi0032 ",
        "dora_form_entity_type": "payment institution",
    }
    saved = app_client.put("/api/config", headers=headers, json=good)
    assert saved.status_code == 200, saved.text
    body = app_client.get("/api/config", headers=headers).json()
    assert body["dora_lei"] == LEI and body["dora_form_entity_type"] == "payment institution"
    for field, value in (
        ("dora_lei", LEI[:-1] + "3"),
        ("dora_parent_lei", "12345"),
        ("dora_form_entity_type", "a bank"),
        ("dora_contact_email", "cara at korppi"),
        ("dora_second_contact_phone", "09 123 4567"),
    ):
        refused = app_client.put("/api/config", headers=headers, json={**good, field: value})
        assert refused.status_code == 422 and field in refused.text
    _sign_in(app_client, "admin")
    page = app_client.get("/settings").text
    assert f'value="{LEI}"' in page and '<option value="payment institution" selected>' in page


def test_the_type_of_entity_follows_the_entity_type_where_that_is_clear():
    def shown(**config):
        return dora_form_service.entity_type(CustomerConfig(**config))

    assert shown(entity_type="credit_institution", dora_form_entity_type="") == "credit institution"
    assert shown(entity_type="payment_or_e_money_institution", dora_form_entity_type="") == ""
    assert shown(entity_type="credit_institution", dora_form_entity_type="trading venue") == "trading venue"
