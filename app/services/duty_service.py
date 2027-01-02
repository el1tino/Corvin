"""What the laws ask for besides the reports with a time limit.

These messages have no number of hours of their own, so the deadline clocks
do not know them. Under DORA:

- clients are told of a major incident that affects their financial
  interests (Regulation 2022/2554 Article 19(3));
- the authority is told when an incident reported as major never was one
  (Implementing Regulation 2025/302 Article 5);
- the intermediate report is sent once regular activities are back, without
  waiting for its 72 hours (Regulation 2022/2554 Article 19(4)(b)), and sent
  again if they came back after it (Delegated Regulation 2025/301
  Article 5(1)(b));
- the authority is told when a report will be late (2025/301 Article 5(3));
- an incident that disrupted core activities is reviewed afterwards
  (Regulation 2022/2554 Article 13(2); post_incident_service).

Under GDPR:

- the people affected are told of a breach likely to put them at high risk
  (Article 34(1)), unless a condition of Article 34(3) is met
  (individuals_service);
- what the notification to the authority left out follows (Article 33(4)).

Under Singapore's PDPA:

- the people affected are told of a breach likely to do them significant harm
  (section 26D(2)), unless one of the exceptions of section 26D(5) to (7)
  holds. One that had to be reported for its scale only is not told to them.

Under the UK's rules for operational incidents, a firm that sends the
detailed report:

- updates it after a significant change, and once the incident is resolved
  (FCA SUP 15.18.8R, PRA Regulatory Reporting 25.3). Corvin sees three of
  those changes for itself: it is resolved, it meets another threshold, or
  its origin is found;
- finishes it, which also withdraws it (FCA PS26/2, chapter 2), so Corvin
  asks when the incident was resolved. That last report says what the review
  after the incident found (SUP 15 Annex 15.1R), so the review comes first.

All but the delay are owed as soon as the incident's own records say so, and
keep it from being closed like an open deadline does. The delay is only
offered: nobody but the entity knows that it can't send a report in time.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, datetime

from ..clocks.models import Deadline
from ..clocks.start_dates import in_force, legal_day
from ..drafting import uk_form
from ..laws import MAS_INCIDENT, PDPA, UK_INCIDENT, report_kind
from ..models import ClassificationRun, Draft, Incident
from ..schemas.facts import (
    CLIENTS_AFFECTED,
    LISTED_DATA,
    OTHER_HARM,
    OWN_SOUNDNESS,
    RECOVERED_AT,
    RESOLVED_AT,
    stored_time,
)
from . import approval_service, clock_service, individuals_service, post_incident_service
from .clock_service import (
    CLIENT_NOTICE,
    DELAY_NOTICE,
    FRAMEWORK_STAGES,
    INDIVIDUALS,
    MAS_FINAL,
    MAS_INITIAL,
    PDPA_INDIVIDUALS,
    STAGE_LABEL,
    UK_FINAL,
    UK_FIRST,
    UK_UPDATE,
    WITHDRAWAL,
)

INTERMEDIATE = "dora_intermediate"
# What an intermediate report says until regular activities are back. A sent
# report that still says it did not tell the authority about the recovery.
NOT_RECOVERED = "not yet when this report was written"
NOTIFICATION = "gdpr_article_33"
# Not a text to send: the review after a major incident.
REVIEW = "dora_review"
# What the UK form says of it: when it was done, what it found, what is done about it.
UK_REVIEW = ("closed", "lessons", "remedial")
# What the GDPR notification says where something is not known yet. While the
# last one sent still says it, the rest is owed.
TO_FOLLOW = "Not known yet. It will follow without undue further delay (Article 33(4))."


@dataclass(frozen=True)
class NoticeRule:
    """One of them, with the law it comes from. A change in the law is a new
    entry with its own start date, as for the time limits."""

    version: int
    applies_from: date
    stage: str
    law: str
    in_words: str
    regime: str = "dora"
    about: str = "Who else to tell"  # its heading on the Rules page


RULES = (
    NoticeRule(
        1,
        date(2025, 1, 17),
        CLIENT_NOTICE,
        "Regulation 2022/2554, Article 19(3)",
        "Clients are told, without undue delay, of a major incident that affects their financial interests",
    ),
    NoticeRule(
        1,
        date(2025, 3, 12),
        INTERMEDIATE,
        "Regulation 2022/2554, Article 19(4)(b), and Delegated Regulation 2025/301, Article 5(1)(b)",
        "Once regular activities are back, the intermediate report is sent, or updated if it was sent "
        "before, without undue delay",
    ),
    NoticeRule(
        1,
        date(2025, 3, 12),
        DELAY_NOTICE,
        "Delegated Regulation 2025/301, Article 5(3)",
        "The authority is told of a late report, and why, before its time limit",
    ),
    NoticeRule(
        1,
        date(2025, 3, 12),
        WITHDRAWAL,
        "Implementing Regulation 2025/302, Article 5",
        "The authority is told when an incident reported as major never met the criteria",
    ),
    NoticeRule(
        1,
        date(2025, 1, 17),
        REVIEW,
        "Regulation 2022/2554, Article 13(2)",
        "A major incident that disrupted core activities is reviewed: what caused it, whether what was done "
        "worked, and what has to improve",
        about="After the incident",
    ),
    NoticeRule(
        1,
        date(2018, 5, 25),
        INDIVIDUALS,
        "GDPR Article 34(1)",
        "The people affected are told, without undue delay, of a breach likely to put them at high risk",
        "gdpr",
    ),
    NoticeRule(
        1,
        date(2018, 5, 25),
        NOTIFICATION,
        "GDPR Article 33(4)",
        "What the notification left out follows without undue further delay",
        "gdpr",
    ),
    NoticeRule(
        1,
        date(2021, 2, 1),
        PDPA_INDIVIDUALS,
        "PDPA section 26D(2)",
        "The people affected are told of a breach likely to do them significant harm, at the same time as "
        "the PDPC or after it, as soon as practicable",
        PDPA,
    ),
    NoticeRule(
        1,
        date(2027, 3, 18),
        UK_UPDATE,
        "SUP 15.18.8R, Regulatory Reporting 25.3",
        "A detailed report is updated, as soon as practicable, after a significant change and once the "
        "incident is resolved",
        UK_INCIDENT,
    ),
)


@dataclass(frozen=True)
class Duty:
    """Something still owed. `stage` is the text that settles it; without
    one, a question has to be answered first (`section` says where). `after`
    is the report that has to go out before it."""

    what: str
    why: str
    stage: str | None = None
    section: str = "drafts"
    after: str | None = None


def versions_of(stage: str) -> Sequence[NoticeRule]:
    return [rule for rule in RULES if rule.stage == stage]


def rule_for(stage: str, incident: Incident) -> NoticeRule:
    """The version in force when the organisation became aware."""
    country = (incident.regulatory_profile or {}).get("member_state")
    day = legal_day(incident.awareness_at or incident.created_at, country)
    return in_force(versions_of(stage), day)


def _delivered(incident: Incident, *stages: str) -> list[Draft]:
    """Sent, not disputed by a second person and not rejected by the
    authority, earliest first."""
    found = [
        d
        for d in incident.drafts
        if d.stage.value in stages and clock_service.stands(incident, d) and not clock_service.answered_no(d)
    ]
    return sorted(found, key=sent_at)


def sent_at(draft: Draft) -> datetime:
    assert draft.submitted_at is not None  # only sent drafts are asked
    return draft.submitted_at


def _result(run: ClassificationRun | None, regime: str) -> str | None:
    return (run.results.get(regime) or {}).get("result") if run else None


def _clients_untold(incident: Incident) -> bool:
    return incident.facts.get(CLIENTS_AFFECTED) is True and not _delivered(incident, CLIENT_NOTICE)


def _still_reported_as_major(incident: Incident) -> bool:
    """The last thing the authority heard under DORA is a report."""
    reports = [
        d
        for d in incident.drafts
        if d.stage.value in FRAMEWORK_STAGES["dora"] and clock_service.stands(incident, d)
    ]
    withdrawn = _delivered(incident, WITHDRAWAL)
    return bool(reports) and not (withdrawn and sent_at(withdrawn[-1]) >= max(map(sent_at, reports)))


def _recovery_untold(incident: Incident) -> bool:
    """Regular activities came back after the last intermediate report or,
    before there is one, after the initial notification: earlier than that the
    status has not changed since, and the 72 hours run."""
    recovered = stored_time(incident.facts.get(RECOVERED_AT))
    if recovered is None or _delivered(incident, "dora_final"):
        return False
    if sent := _delivered(incident, INTERMEDIATE):
        return sent_at(sent[-1]) < recovered or NOT_RECOVERED in sent[-1].content
    notified = _delivered(incident, "dora_initial")
    return bool(notified) and sent_at(notified[0]) < recovered


def owed(incident: Incident, run: ClassificationRun | None) -> list[Duty]:
    """What is owed now under the confirmed decision `run`."""
    return [
        *_owed_under_dora(incident, run),
        *_rest_owed(incident, run),
        *_owed_to_the_people(incident, run),
        *_owed_under_uk(incident, run),
        *_review_owed(incident, run),  # last: everything else is more urgent
    ]


def _owed_under_dora(incident: Incident, run: ClassificationRun | None) -> list[Duty]:
    result = _result(run, "dora")
    if result == "not_reportable":
        waiting = "dora" in approval_service.contested_regimes(incident)
        if waiting or not _still_reported_as_major(incident):
            return []
        return [
            Duty(
                "Tell the authority that this incident is not major after all",
                "It was reported as major. If it never met the criteria, the authority must be told, and why "
                f"({rule_for(WITHDRAWAL, incident).law}). If it did meet them for a while, it stays major: "
                "correct the facts instead",
                WITHDRAWAL,
            )
        ]
    if result != "reportable":
        return []
    found = []
    if _clients_untold(incident):
        found.append(
            Duty(
                "Tell the clients whose financial interests are affected",
                f"Without undue delay ({rule_for(CLIENT_NOTICE, incident).law})",
                CLIENT_NOTICE,
            )
        )
    if _recovery_untold(incident):
        report = "an updated" if _delivered(incident, INTERMEDIATE) else "the"
        found.append(
            Duty(
                f"Send {report} intermediate report: regular activities are back",
                f"Without undue delay ({rule_for(INTERMEDIATE, incident).law})",
                INTERMEDIATE,
            )
        )
    if incident.facts.get(CLIENTS_AFFECTED) is None and incident.erased_at is None:
        found.append(
            Duty(
                "Say whether clients' financial interests are affected",
                f"If they are, the clients must be told ({rule_for(CLIENT_NOTICE, incident).law})",
                section="facts",
            )
        )
    return found


def individuals_told(incident: Incident) -> datetime | None:
    """When the people affected were first told of the breach."""
    told = _delivered(incident, *(law.notice for law in individuals_service.LAWS.values()))
    return sent_at(told[0]) if told else None


def last_notification(incident: Incident) -> Draft | None:
    """The last notification of the breach the authority has."""
    sent = _delivered(incident, *(law.notification for law in individuals_service.LAWS.values()))
    return sent[-1] if sent else None


def _rest_owed(incident: Incident, run: ClassificationRun | None) -> list[Duty]:
    last = last_notification(incident)
    if _result(run, "gdpr") != "reportable" or last is None or not (left := last.content.count(TO_FOLLOW)):
        return []
    return [
        Duty(
            "Send the supervisory authority what the breach notification left out",
            f"It said that {left} thing{'' if left == 1 else 's'} would follow. That is due without undue "
            f"further delay ({rule_for(NOTIFICATION, incident).law})",
            NOTIFICATION,
        )
    ]


def _owed_to_the_people(incident: Incident, run: ClassificationRun | None) -> list[Duty]:
    """Under the GDPR or the PDPA, whichever found the breach reportable."""
    breach_law = individuals_service.law_of(run)
    if breach_law is None:
        return []
    found = []
    to_be_told = individuals_service.to_be_told(run)
    law = rule_for(breach_law.notice, incident).law
    exemption = individuals_service.exemption(incident, run)
    if to_be_told and individuals_told(incident) is None:
        if individuals_service.is_public(exemption):
            found.append(
                Duty(
                    "Publish a notice for the people affected by the breach",
                    "Telling each of them would take disproportionate effort, so a public notice has to tell "
                    f"them as well ({individuals_service.CONDITIONS[individuals_service.PUBLIC_NOTICE].law})",
                    INDIVIDUALS,
                )
            )
        elif exemption is None:
            found.append(
                Duty(
                    "Tell the people affected by the breach",
                    f"Significant harm to them is likely, so they are told as soon as practicable, but not "
                    f"before the PDPC ({law})"
                    if breach_law.regime == PDPA
                    else f"The risk to them is likely high, so they are told without undue delay ({law})",
                    breach_law.notice,
                    after=breach_law.notification if breach_law.regime == PDPA else None,
                )
            )
    asked = (LISTED_DATA, OTHER_HARM) if breach_law.regime == PDPA else (individuals_service.HIGH_RISK,)
    answers = [incident.facts.get(name) for name in asked]
    if to_be_told is None and incident.erased_at is None and None in answers and True not in answers:
        found.append(
            Duty(
                "Say whether the breach is likely to do people significant harm"
                if breach_law.regime == PDPA
                else "Say whether the breach is likely to put people at high risk",
                f"If it is, they must be told ({law})",
                section="facts",
            )
        )
    return found


# --- the UK's rules for operational incidents ----------------------------------------


def sends_detailed_report(incident: Incident, run: ClassificationRun) -> bool:
    return report_kind(clock_service.clock_profile(incident, run)) == "detailed"


def uk_reports(incident: Incident, *stages: str) -> list[Draft]:
    """The reports the regulator has, earliest first. What was withdrawn no
    longer counts."""
    withdrawn_at = clock_service.uk_withdrawn_at(incident)
    return [d for d in _delivered(incident, *stages) if withdrawn_at is None or sent_at(d) > withdrawn_at]


def uk_thresholds(run: ClassificationRun | None) -> set[str]:
    return set((run.results.get(UK_INCIDENT) or {}).get("fired_rules", [])) if run else set()


def _changes_untold(incident: Incident, run: ClassificationRun) -> list[str]:
    """The significant changes Corvin can see since the last report."""
    sent = uk_reports(incident, UK_FIRST, UK_UPDATE)
    if not sent or uk_reports(incident, UK_FINAL):
        return []
    last = sent[-1]
    found = []
    resolved_at = stored_time(incident.facts.get(RESOLVED_AT))
    if resolved_at is not None and (sent_at(last) < resolved_at or uk_form.STILL_OPEN in last.content):
        found.append("the incident is resolved")
    if uk_thresholds(run) - uk_thresholds(clock_service.decision_at(incident, sent_at(last))):
        found.append("it meets a threshold that it did not meet before")
    elif incident.facts.get(OWN_SOUNDNESS) is True and uk_form.ONLY_TO_THE_FCA in last.content.splitlines():
        found.append("the PRA must be told as well")
    origin = (incident.uk_form or {}).get("origin")
    told = any(line in last.content for line in uk_form.ORIGIN_NAMED)
    if origin not in (None, uk_form.ORIGIN_UNKNOWN) and not told:
        found.append("the origin is now known")
    return found


def _uk_withdrawal_owed(incident: Incident, run: ClassificationRun | None) -> bool:
    """Reported to the regulator, and a settled decision says that it is not
    reportable after all."""
    return (
        _result(run, UK_INCIDENT) == "not_reportable"
        and UK_INCIDENT not in approval_service.contested_regimes(incident)
        and bool(uk_reports(incident, UK_FIRST, UK_UPDATE))
        and not uk_reports(incident, UK_FINAL)
    )


def uk_withdrawal_note(incident: Incident, run: ClassificationRun | None) -> str | None:
    """The short report has no final phase, so it is not withdrawn by a
    report. PS26/2 says whom to ask, not that it must be done."""
    if run is None or sends_detailed_report(incident, run) or not _uk_withdrawal_owed(incident, run):
        return None
    return (
        "This incident was reported to the FCA and is now found not reportable. To withdraw the report, "
        "contact your supervisor or the FCA's contact centre (PS26/2, chapter 2)."
    )


def _owed_under_uk(incident: Incident, run: ClassificationRun | None) -> list[Duty]:
    if run is None or not sends_detailed_report(incident, run):
        return []
    if _uk_withdrawal_owed(incident, run):
        return [
            Duty(
                "Withdraw the FCA/PRA report: send the final report",
                "The incident was reported and is found not reportable after all. A detailed report is "
                "withdrawn by finalising it (FCA PS26/2, chapter 2)",
                UK_FINAL,
            )
        ]
    if _result(run, UK_INCIDENT) != "reportable":
        return []
    found = []
    law = rule_for(UK_UPDATE, incident).law
    if changes := _changes_untold(incident, run):
        found.append(
            Duty(
                f"Send the FCA/PRA an update: {' and '.join(changes)}",
                f"As soon as practicable ({law})",
                UK_UPDATE,
            )
        )
    if incident.facts.get(RESOLVED_AT) is None and incident.erased_at is None:
        found.append(
            Duty(
                "Say when the incident was resolved, once it is",
                "The update and the final report depend on it (SUP 15.18.8R and 15.18.9R, Regulatory "
                "Reporting 25.3 and 25.4)",
                section="facts",
            )
        )
    return found


# --- the review after the incident ----------------------------------------------------


def has_review(incident: Incident, run: ClassificationRun | None) -> bool:
    """Whether a review after the incident belongs to it: a major one under
    DORA, or one that a UK firm sends the detailed report about."""
    if post_incident_service.is_major(run):
        return True
    return (
        run is not None and _result(run, UK_INCIDENT) == "reportable" and sends_detailed_report(incident, run)
    )


def review_due(incident: Incident, run: ClassificationRun | None) -> bool:
    """Whether it is time for it: not while people are still dealing with
    the incident."""
    if incident.erased_at is not None or not has_review(incident, run):
        return False
    if post_incident_service.is_major(run):
        recovered = stored_time(incident.facts.get(RECOVERED_AT)) is not None
        return recovered or bool(_delivered(incident, "dora_final"))
    return stored_time(incident.facts.get(RESOLVED_AT)) is not None and not uk_reports(incident, UK_FINAL)


def _review_owed(incident: Incident, run: ClassificationRun | None) -> list[Duty]:
    if not review_due(incident, run):
        return []
    law = rule_for(REVIEW, incident).law
    if not post_incident_service.is_major(run):
        if all(key in (incident.uk_form or {}) for key in UK_REVIEW):
            return []
        what = "Review the incident and put what came out on the FCA/PRA form"
        why = (
            "The final report says what the review found and what is done about it (SUP 15.18.9R, "
            "Regulatory Reporting 25.4)"
        )
    elif not post_incident_service.missing(incident):
        return []
    elif "disrupted" not in post_incident_service.answers(incident):
        what = "Say whether the incident disrupted core activities"
        why = f"If it did, it has to be reviewed ({law})"
    else:
        what = "Review the incident and record what came out"
        why = f"A major incident that disrupted core activities is reviewed afterwards ({law})"
    return [Duty(what, why, section=post_incident_service.SECTION)]


# --- a report that will be late ------------------------------------------------------


def report_to_delay(incident: Incident, run: ClassificationRun | None) -> Deadline | None:
    """The next DORA report nobody has sent yet: the one a delay notice is
    about. None when all were sent, or none is due."""
    clock = clock_service.compute_incident_clocks(incident, run).get("dora")
    for deadline, stage in zip(clock.deadlines if clock else [], FRAMEWORK_STAGES["dora"], strict=False):
        if clock_service.earliest_submission(incident, stage) is None:
            return deadline
    return None


def delays_told(incident: Incident) -> dict[str, datetime]:
    """When the authority was first told that a report would be late, by the
    report's label. A notice is about the report that was next when it went."""
    told: dict[str, datetime] = {}
    for notice in _delivered(incident, DELAY_NOTICE):
        for stage in FRAMEWORK_STAGES["dora"]:
            sent = clock_service.earliest_submission(incident, stage)
            if sent is None or sent > sent_at(notice):
                told.setdefault(STAGE_LABEL[stage], sent_at(notice))
                break
    return told


# --- what can be drafted -------------------------------------------------------------


def available_stages(incident: Incident, run: ClassificationRun | None) -> dict[str, list[str]]:
    """The texts that make sense for the incident now, by regime."""
    results = run.results if run else {}
    found = {
        fw: list(s) for fw, s in FRAMEWORK_STAGES.items() if results.get(fw, {}).get("result") == "reportable"
    }
    if MAS_INCIDENT in found:
        # A call is recorded, not drafted, and before February 2026 MAS expected
        # no initial report: then its clock has none.
        clock = clock_service.compute_incident_clocks(incident, run).get(MAS_INCIDENT)
        expected = {deadline.label for deadline in clock.deadlines} if clock else set()
        found[MAS_INCIDENT] = [s for s in (MAS_INITIAL, MAS_FINAL) if STAGE_LABEL[s] in expected]
    if "dora" in found:
        if incident.facts.get(CLIENTS_AFFECTED) is True:
            found["dora"].append(CLIENT_NOTICE)
        late = report_to_delay(incident, run)
        if late is not None and late.label not in delays_told(incident):
            found["dora"].append(DELAY_NOTICE)
    elif any(duty.stage == WITHDRAWAL for duty in owed(incident, run)):
        found = {"dora": [WITHDRAWAL], **found}
    breach_law = individuals_service.law_of(run)
    forbidden = individuals_service.is_forbidden(individuals_service.exemption(incident, run))
    if breach_law is not None and individuals_service.to_be_told(run) and not forbidden:
        found[breach_law.regime].append(breach_law.notice)
    if run is not None and UK_INCIDENT in found:
        found[UK_INCIDENT] = [s for s in found[UK_INCIDENT] if uk_not_yet(incident, run, s) is None]
    elif run is not None and sends_detailed_report(incident, run) and _uk_withdrawal_owed(incident, run):
        found[UK_INCIDENT] = [UK_FINAL]
    return found


def uk_not_yet(incident: Incident, run: ClassificationRun, stage: str) -> str | None:
    """Why a report on a reportable incident makes no sense now, if it does not."""
    if stage == UK_FIRST:
        return None
    if not sends_detailed_report(incident, run):
        return "This firm sends one short report, once (SUP 15.18.4G and 15.18.6R(3))"
    if stage == UK_UPDATE and not uk_reports(incident, UK_FIRST):
        return "An update follows the first report. Record the first report as sent first"
    if stage == UK_FINAL and incident.facts.get(RESOLVED_AT) is None:
        return "The final report comes once the incident is resolved. Say under Facts when it was"
    return None
