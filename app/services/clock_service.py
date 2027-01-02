"""Bridges a confirmed ClassificationRun to the pure app.clocks functions.

Deadlines are only computed, and only shown as authoritative, for a
framework whose *confirmed* classification result is "reportable". An
unconfirmed engine recommendation must never start a statutory clock.

DORA's intermediate and final clocks, and the NIS2 final report, run from
an earlier report actually being sent, so they are anchored on the moment a
human recorded a draft as submitted (Draft.submitted_at). Until that
happens they are projected off the previous stage's due date and flagged as
provisional. The time is the one the authority shows (brief item H1), and a
report the authority rejected still anchors them, so a rejection never moves
a follow-up deadline later; its own milestone is open again. DORA's final
report runs from the latest intermediate report, since an updated
intermediate report restarts it.

Before anyone confirms a classification, provisional_deadlines() shows the
earliest each first deadline can fall if the incident is reportable (brief
item C8). They are labelled as provisional and never start a clock. A
confirmed "not reportable" decision that waits for a second person's check
(brief item C6) keeps them for the regimes in question.

The UK's rules for operational incidents (clocks/uk.py) and MAS's in
Singapore (clocks/mas.py) count neither from awareness nor from an earlier
report. So their clocks run without an awareness time too, and never leave the
page without a deadline because a time was not filled in.

MAS's count from discovery. Corvin takes that as the moment the incident was
detected, the stricter of the two readings of MAS's FAQ (A12 and A14). A firm
that only found out later how serious it is can record that time, which counts
once a second person agreed (the owner's decision, 1 January 2027).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import date, datetime, timedelta
from typing import Any, Literal

from .. import laws
from ..clocks import (
    Deadline,
    FrameworkClock,
    MasClock,
    UkClock,
    compute_dora_clock,
    compute_gdpr_clock,
    compute_mas_clock,
    compute_nis2_clock,
    compute_pdpa_clock,
    compute_uk_clock,
)
from ..clocks import dora as dora_clocks
from ..clocks import mas as mas_clocks
from ..clocks import pdpa as pdpa_clocks
from ..clocks import uk as uk_clocks
from ..clocks.utils import ensure_utc
from ..laws import MAS_INCIDENT, PDPA, UK_INCIDENT, law_name
from ..models import Approval, ClassificationRun, DraftStatus, Incident, IncidentStatus
from ..schemas.facts import (
    DEADLINE_FACTS,
    PAYMENTS_AFFECTED,
    PERSONAL_DATA,
    RESOLVED_AT,
    TRUST_SERVICES_AFFECTED,
    stored_time,
)
from . import applicability_service, approval_service
from .working_day_service import uk_working_day, weekend_rule

# The recorded event each clock runs from.
ANCHOR_LABELS = {
    "classified_as_major": "classified as major",
    "awareness": "awareness",
    "detection": "detection",
    "earliest": "the earlier of detection and awareness",
    "repeat_check": "the check that found these incidents",
    "found_reportable": "the decision that it is reportable",
    "recorded": "when it was recorded in Corvin",
    "discovery": "finding out how serious it is",
}

FRAMEWORK_STAGES = {
    "dora": ["dora_initial", "dora_intermediate", "dora_final"],
    "nis2": ["nis2_early_warning", "nis2_notification", "nis2_final"],
    "gdpr": ["gdpr_article_33"],
    UK_INCIDENT: ["uk_initial", "uk_intermediate", "uk_final"],
    MAS_INCIDENT: ["mas_call", "mas_initial", "mas_final"],
    PDPA: ["pdpa_commission"],
}
UK_FIRST, UK_UPDATE, UK_FINAL = FRAMEWORK_STAGES[UK_INCIDENT]
MAS_CALL, MAS_INITIAL, MAS_FINAL = FRAMEWORK_STAGES[MAS_INCIDENT]

# Messages with no number of hours, so no clock (duty_service.py).
CLIENT_NOTICE, WITHDRAWAL, DELAY_NOTICE = "dora_clients", "dora_withdrawal", "dora_delay"
INDIVIDUALS, PDPA_INDIVIDUALS = "gdpr_individuals", "pdpa_individuals"
NOTICES = (CLIENT_NOTICE, WITHDRAWAL, DELAY_NOTICE, INDIVIDUALS, PDPA_INDIVIDUALS)

# What each draft is called, which for a report is also the clock milestone
# it answers. Labels repeat across frameworks ("Final report"), so a
# milestone is identified by its (framework, label) pair, never by the
# label alone.
STAGE_LABEL = {
    "dora_initial": "Initial notification",
    "dora_intermediate": "Intermediate report",
    "dora_final": "Final report",
    "nis2_early_warning": "Early warning",
    "nis2_notification": "Incident notification",
    "nis2_final": "Final report",
    "gdpr_article_33": "Supervisory authority notification",
    UK_FIRST: uk_clocks.FIRST,
    UK_UPDATE: uk_clocks.UPDATE,
    UK_FINAL: uk_clocks.FINAL,
    MAS_CALL: mas_clocks.CALL,
    MAS_INITIAL: mas_clocks.INITIAL,
    MAS_FINAL: mas_clocks.FINAL,
    "pdpa_commission": pdpa_clocks.NOTIFICATION,
    CLIENT_NOTICE: "Notice to clients",
    WITHDRAWAL: "Notice that it is not major",
    DELAY_NOTICE: "Notice of a delay",
    INDIVIDUALS: "Notice to the people affected",
    PDPA_INDIVIDUALS: "Notice to the people affected",
}

_STAGE_BY_MILESTONE = {
    (framework, STAGE_LABEL[stage]): stage
    for framework, stages in FRAMEWORK_STAGES.items()
    for stage in stages
}


@dataclass(frozen=True)
class OpenDeadline:
    """A statutory milestone not yet met, with the draft stage that meets it."""

    framework: str
    stage: str
    deadline: Deadline


def stands(incident: Incident, draft) -> bool:
    """Recorded as submitted, and no second person disputed it (brief item
    C6). A submission still waiting for its check counts for the clocks
    that run from it, so they start at once."""
    return draft.submitted_at is not None and approval_service.submission_state(incident, draft) != "rejected"


def _submissions(incident: Incident, stage: str) -> list[datetime]:
    return [
        d.submitted_at
        for d in incident.drafts
        if d.submitted_at is not None and d.stage.value == stage and stands(incident, d)
    ]


def earliest_submission(incident: Incident, stage: str) -> datetime | None:
    """The first time this stage reached the authority, for clocks that run
    from the first report (a later correction does not restart them)."""
    times = _submissions(incident, stage)
    return min(times) if times else None


def latest_submission(incident: Incident, stage: str) -> datetime | None:
    """The most recent submission, for DORA's final report: one month after
    "the latest updated intermediate report" (2025/301 Article 5(1)(c))."""
    times = _submissions(incident, stage)
    return max(times) if times else None


def _first_found_reportable(
    incident: Incident, framework: str, *, after: datetime | None = None
) -> datetime | None:
    """When a person first confirmed a classification that found the
    incident reportable, not the first confirmation of any kind: an incident
    first judged not reportable and later found reportable gets its hours
    from the later call. If it was found reportable, then not, then
    reportable again, the earliest call counts, which is the earlier and
    safer deadline."""
    times = [
        run.confirmed_at
        for run in incident.classification_runs
        if run.is_confirmed
        and run.confirmed_at is not None
        and run.results.get(framework, {}).get("result") == "reportable"
        and (after is None or run.confirmed_at > after)
    ]
    return min(times) if times else None


def dora_classified_as_major_at(incident: Incident) -> datetime | None:
    """DORA's initial notification runs from the first classification as a
    major ICT-related incident (2025/301 Article 5(1)(a))."""
    return _first_found_reportable(incident, "dora")


def uk_withdrawn_at(incident: Incident) -> datetime | None:
    """When a detailed UK report was last withdrawn: its final report was
    sent while the decision was that the incident is not reportable. What
    was sent until then no longer counts if it is reportable after all."""
    times = [
        sent_at
        for sent_at in _submissions(incident, UK_FINAL)
        if (run := decision_at(incident, sent_at)) is not None
        and run.results.get(UK_INCIDENT, {}).get("result") == "not_reportable"
    ]
    return max(times) if times else None


def uk_decided_at(incident: Incident) -> datetime | None:
    """When a person first found it reportable under the UK's rules, which
    the 24 hours run from. After a withdrawal, the next time they did."""
    return _first_found_reportable(incident, UK_INCIDENT, after=uk_withdrawn_at(incident))


def decision_at(incident: Incident, moment: datetime) -> ClassificationRun | None:
    """The confirmed decision that stood at `moment`."""
    stood = [
        run
        for run in incident.classification_runs
        if run.is_confirmed and run.confirmed_at is not None and run.confirmed_at <= moment
    ]
    return stood[-1] if stood else None


def clock_profile(incident: Incident, confirmed_run: ClassificationRun) -> dict:
    """The regulatory profile deadlines are computed under: the one frozen on
    the incident at its first confirmation, or failing that the one the
    governing run used. Never today's settings (brief item C2)."""
    return incident.regulatory_profile or confirmed_run.profile or {}


def compute_incident_clocks(
    incident: Incident,
    confirmed_run: ClassificationRun | None,
    *,
    profile: dict | None = None,
    values: Mapping[str, Any] | None = None,
) -> dict[str, FrameworkClock]:
    """The deadline clocks of the confirmed classification. `profile` and
    `values` (of `runs_from`) stand in for the incident's own, to see what a
    change would do before it is made (brief item C6)."""
    if confirmed_run is None:
        return {}
    profile = profile if profile is not None else clock_profile(incident, confirmed_run)
    now = {**runs_from(incident), **(values or {})}
    clocks: dict[str, FrameworkClock] = {}
    if now["awareness_at"] is not None:
        clocks = _clocks_from_awareness(incident, confirmed_run, profile, now)
    if confirmed_run.results.get(UK_INCIDENT, {}).get("result") == "reportable":
        clocks[UK_INCIDENT] = _uk_clock(incident, confirmed_run, profile, now)
    if confirmed_run.results.get(MAS_INCIDENT, {}).get("result") == "reportable" and (
        mas := _mas_clock(incident, profile, now)
    ):
        clocks[MAS_INCIDENT] = mas
    if confirmed_run.results.get(PDPA, {}).get("result") == "reportable":
        decided_at = _first_found_reportable(incident, PDPA) or confirmed_run.confirmed_at
        assert decided_at is not None  # a confirmed run has it
        clocks[PDPA] = compute_pdpa_clock(decided_at)
        clocks[PDPA].anchor_event, clocks[PDPA].anchor_at = "found_reportable", decided_at
    for framework, clock in clocks.items():
        version = (confirmed_run.ruleset_versions or {}).get(framework)
        clock.rule_version = f"{framework}_v{version}" if version is not None else None
        clock.profile_version = profile.get("version")
    return clocks


# The columns of an incident that deadlines run from. Some facts do as well
# (DEADLINE_FACTS): no classification decides on them, so unlike the other
# facts they count as they are now, not as they were when it was confirmed.
FINAL_EXPECTED = "uk_final_expected_on"
DISCOVERED, FINAL_ALLOWED = "mas_discovered_at", "mas_final_allowed_on"
TIME_COLUMNS = ("detected_at", "awareness_at", FINAL_EXPECTED, DISCOVERED, FINAL_ALLOWED)
# Those of them that are a day.
DAY_COLUMNS = (FINAL_EXPECTED, FINAL_ALLOWED)


def runs_from(incident: Incident) -> dict[str, Any]:
    """What the deadlines run from, besides decisions and sent reports."""
    return {
        **{name: getattr(incident, name) for name in TIME_COLUMNS},
        **{name: incident.facts.get(name) for name in DEADLINE_FACTS},
    }


def first_detected(incident: Incident, values: Mapping[str, Any] | None = None) -> tuple[str, datetime]:
    """(event, time) of first detecting it, which starts the 4 hours for
    payment services in the UK and MAS's deadlines. Nobody knows of an
    incident before it is detected, so the earlier of the two times counts.
    With neither, when it was recorded: the latest it can have been."""
    now = {**runs_from(incident), **(values or {})}
    times = (("detection", now["detected_at"]), ("awareness", now["awareness_at"]))
    known = [(event, at) for event, at in times if at is not None]
    return min(known, key=lambda k: k[1]) if known else ("recorded", ensure_utc(incident.created_at))


def discovered(incident: Incident, values: Mapping[str, Any] | None = None) -> tuple[str, datetime]:
    """(event, time) that MAS's deadlines run from: detecting it, or finding
    out later how serious it is, where a second person agreed to that."""
    event, at = first_detected(incident, values)
    later = {**runs_from(incident), **(values or {})}[DISCOVERED]
    return ("discovery", later) if later is not None and later > at else (event, at)


def _mas_clock(incident: Incident, profile: dict, values: Mapping[str, Any] | None = None) -> MasClock | None:
    """None for a firm that is under no notice of MAS."""
    notice = laws.mas_notice(profile)
    if notice is None:
        return None
    event, discovered_at = discovered(incident, values)
    allowed_on = {**runs_from(incident), **(values or {})}[FINAL_ALLOWED]
    clock = compute_mas_clock(discovered_at, notice=notice, allowed_on=allowed_on)
    clock.anchor_event, clock.anchor_at = event, discovered_at
    return clock


def _uk_clock(
    incident: Incident, confirmed_run: ClassificationRun, profile: dict, now: Mapping[str, Any]
) -> UkClock:
    event, detected_at = first_detected(incident, now)
    decided_at = uk_decided_at(incident) or confirmed_run.confirmed_at
    assert decided_at is not None  # a confirmed run has it
    # While nobody has said that payments are not affected, the earlier limit stands.
    payments = laws.provides_payment_services(profile) and now[PAYMENTS_AFFECTED] is not False
    clock = compute_uk_clock(
        decided_at,
        detected_at,
        payment_services=payments,
        phased=laws.report_kind(profile) == "detailed",
        is_working_day=uk_working_day,
        resolved_at=stored_time(now[RESOLVED_AT]),
        final_expected_on=now[FINAL_EXPECTED],
    )
    clock.anchor_event, clock.anchor_at = (
        (event, detected_at) if payments else ("found_reportable", decided_at)
    )
    return clock


def _trust_services_affected(profile: dict, facts: Mapping[str, Any]) -> bool | None:
    """None while a trust service provider has not said."""
    return facts.get(TRUST_SERVICES_AFFECTED) if profile.get("nis2_trust_services") else False


def _clocks_from_awareness(
    incident: Incident,
    confirmed_run: ClassificationRun,
    profile: dict,
    now: Mapping[str, Any],
) -> dict[str, FrameworkClock]:
    """The clocks of the EU's laws and the UK GDPR."""
    awareness_at = now["awareness_at"]

    def reportable(framework: str) -> bool:
        return confirmed_run.results.get(framework, {}).get("result") == "reportable"

    member_state = profile.get("member_state")
    clocks: dict[str, FrameworkClock] = {}
    anchors: dict[str, tuple[str, datetime]] = {}

    major_at = dora_classified_as_major_at(incident)
    if reportable("dora") and major_at is not None:
        clocks["dora"] = compute_dora_clock(
            awareness_at=awareness_at,
            classification_at=major_at,
            initial_notification_sent_at=earliest_submission(incident, "dora_initial"),
            intermediate_report_sent_at=latest_submission(incident, "dora_intermediate"),
            weekend_rule=weekend_rule(
                profile.get("member_state") or "",
                profile.get("entity_type") or "",
                bool(profile.get("nis2_identified_entity")),
            ),
            member_state=member_state,
        )
        anchors["dora"] = ("classified_as_major", major_at)
    if reportable("nis2"):
        # The anchor depends on the country's law (brief item C7), so the
        # clock sets its own.
        clocks["nis2"] = compute_nis2_clock(
            awareness_at=awareness_at,
            incident_notification_sent_at=earliest_submission(incident, "nis2_notification"),
            detected_at=now["detected_at"],
            member_state=member_state,
            trust_services_affected=_trust_services_affected(profile, now),
        )
    if reportable("gdpr"):
        # From the facts the confirmed decision was made on, not today's
        # facts: an edit after confirmation changes nothing until it is
        # re-classified and confirmed.
        clocks["gdpr"] = compute_gdpr_clock(
            awareness_at=awareness_at,
            high_risk_to_individuals=bool(
                confirmed_run.facts_snapshot.get("breach_likely_high_risk_to_individuals")
            ),
            member_state=member_state,
        )
        anchors["gdpr"] = ("awareness", awareness_at)

    for framework, clock in clocks.items():
        if framework in anchors:
            clock.anchor_event, clock.anchor_at = anchors[framework]
    return clocks


def _milestone(draft) -> tuple[str, str]:
    return (draft.framework, STAGE_LABEL[draft.stage.value])


def answered_no(draft) -> bool:
    """The authority rejected it (brief item H1): the report reached it, so
    clocks that run from it keep running, but its milestone is open again."""
    return draft.status is DraftStatus.REJECTED


def met_at(incident: Incident) -> dict[tuple[str, str], datetime]:
    """(framework, label) of every milestone a submitted draft has met, and
    when it was first sent: a submission a second person checked, or settled
    alone on the emergency path, or recorded before checks existed (brief
    item C6), and that the authority did not reject (H1). Nothing of a UK
    report that was withdrawn counts."""
    found: dict[tuple[str, str], datetime] = {}
    withdrawn_at = uk_withdrawn_at(incident)
    for draft in incident.drafts:
        if (
            draft.submitted_at is not None
            and not (draft.framework == UK_INCIDENT and withdrawn_at and draft.submitted_at <= withdrawn_at)
            and not answered_no(draft)
            and approval_service.submission_state(incident, draft) in (None, "settled")
        ):
            key = _milestone(draft)
            found[key] = min(found.get(key, draft.submitted_at), draft.submitted_at)
    return found


def met_milestones(incident: Incident) -> set[tuple[str, str]]:
    """The milestones in `met_at`."""
    return set(met_at(incident))


def unchecked_milestones(incident: Incident) -> dict[tuple[str, str], Approval]:
    """Milestones with a submission recorded but not yet checked by a
    second person, each with that submission's check. They stay open."""
    met = met_milestones(incident)
    found = {}
    for draft in incident.drafts:
        key = _milestone(draft)
        if (
            draft.submitted_at is not None
            and key not in met
            and not answered_no(draft)
            and approval_service.submission_state(incident, draft) == "unchecked"
        ):
            found[key] = next(
                a
                for a in reversed(incident.approvals)
                if a.kind == approval_service.KIND_SUBMISSION and a.subject_id == draft.id
            )
    return found


def outstanding_deadlines(incident: Incident, clocks: dict[str, FrameworkClock]) -> list[OpenDeadline]:
    """Milestones still to meet, soonest first.

    A milestone whose notification was recorded as submitted is met and
    drops out, so it can no longer be reported as due or overdue; until a
    second person checks the submission, it stays (brief item C6).
    """
    met = met_milestones(incident)
    open_deadlines = [
        OpenDeadline(framework=framework, stage=_STAGE_BY_MILESTONE[(framework, d.label)], deadline=d)
        for framework, clock in clocks.items()
        for d in clock.deadlines
        if (framework, d.label) not in met
    ]
    return sorted(open_deadlines, key=lambda o: o.deadline.due_at)


def nearest_deadline(incident: Incident, clocks: dict[str, FrameworkClock]) -> OpenDeadline | None:
    """The soonest milestone not yet met, across all applicable frameworks."""
    outstanding = outstanding_deadlines(incident, clocks)
    return outstanding[0] if outstanding else None


@dataclass(frozen=True)
class DeadlineChange:
    """How a deadline still to meet would move if a change were made."""

    framework: str
    text: str
    # Later or no longer due: the change needs a second person (brief item C6).
    looser: bool


def _utc(when: datetime) -> str:
    return when.strftime("%Y-%m-%d %H:%M UTC")


def deadline_changes(
    incident: Incident,
    confirmed_run: ClassificationRun | None,
    *,
    profile: dict | None = None,
    values: Mapping[str, Any] | None = None,
    governing: dict | None = None,
) -> list[DeadlineChange]:
    """What a new profile, or new values of what the deadlines run from
    (runs_from), would do to the deadlines still to meet: 'DORA initial
    notification: due 2026-03-14 13:00 UTC, would be 2026-03-16 11:00 UTC'.
    Overdue ones count too.

    `governing`, the profile the incident is under, adds MAS's while they
    are provisional. An hour leaves no room to wait for a decision, so they
    are as binding before it as after."""
    now = compute_incident_clocks(incident, confirmed_run)
    proposed = compute_incident_clocks(incident, confirmed_run, profile=profile, values=values)
    if governing is not None and (mas := _mas_provisional(incident, governing)):
        now[MAS_INCIDENT] = mas
        proposed[MAS_INCIDENT] = _mas_provisional(incident, governing, values) or mas
    current = outstanding_deadlines(incident, now)
    new_due = {(fw, d.label): d.due_at for fw, clock in proposed.items() for d in clock.deadlines}
    changes = []
    for item in current:
        key = (item.framework, item.deadline.label)
        name = f"{law_name(item.framework)} {item.deadline.label.lower()}"
        due, after = item.deadline.due_at, new_due.pop(key, None)
        if after is None:
            changes.append(
                DeadlineChange(item.framework, f"{name}: due {_utc(due)}, would no longer be due", True)
            )
        elif after != due:
            text = f"{name}: due {_utc(due)}, would be {_utc(after)}"
            changes.append(DeadlineChange(item.framework, text, after > due))
    met = met_milestones(incident)
    for (framework, label), after in new_due.items():
        if (framework, label) not in met:
            text = f"{law_name(framework)} {label.lower()}: would be due {_utc(after)}"
            changes.append(DeadlineChange(framework, text, False))
    return changes


# --- before sign-off (brief item C8) -------------------------------------------

NO_AWARENESS_NOTE = (
    "The awareness time is not recorded, so these run from detection, the earliest awareness can be."
)
UK_DECIDE_NOTE = (
    "No deadline runs under {regime} until someone decides whether this is reportable, so decide as soon as "
    "you can. If it is, the first report is expected as soon as practicable, and within {hours} hours of the "
    "decision."
)
PDPA_DECIDE_NOTE = (
    "No deadline runs under the PDPA until someone decides whether the breach must be reported, so decide "
    "without delay. The PDPC expects that within {days} days, by {by}: its guideline, not a legal limit, but "
    "be ready to explain why it took longer. If the breach is notifiable, the PDPC must be told within "
    "{limit} calendar days."
)
PROVISIONAL_NOTE = (
    "No one has confirmed the classification yet. These are the earliest dates possible if the incident is "
    "reportable: provisional, not a confirmed legal deadline."
)
CHECK_PENDING_NOTE = (
    "These were found not reportable, but a second person has not agreed. Until that is settled, these are "
    "the earliest dates possible: provisional, not a confirmed legal deadline."
)
UNDECIDED_NOTE = (
    "Missing facts left {regimes} undecided. Add them, then run and confirm the classification again. Until "
    "then these are the earliest dates possible: provisional, not a confirmed legal deadline."
)


def provisional_note(incident: Incident) -> str:
    """Why this incident's deadlines are provisional, for the page and the API."""
    if incident.classification_confirmed_at is None:
        return PROVISIONAL_NOTE
    notes = []
    if approval_service.contested_regimes(incident):
        notes.append(CHECK_PENDING_NOTE)
    if undecided := approval_service.undecided_regimes(incident):
        notes.append(UNDECIDED_NOTE.format(regimes=" and ".join(law_name(f) for f in undecided)))
    return " ".join(notes)


def waits_for_awareness(incident: Incident, profile: dict) -> Literal["every", "gdpr"] | None:
    """Which deadlines a missing awareness time holds up. The incident rules
    of a country with its own laws do without it, so for its firms it is the
    GDPR's, until a decision has settled that the GDPR wants no report."""
    profile = incident.regulatory_profile or profile
    if laws.country_of(profile.get("entity_type")) is None:
        return "every"
    decisions = [run.results for run in incident.classification_runs if run.is_confirmed]
    reportable = bool(decisions) and (decisions[-1].get("gdpr") or {}).get("result") == "reportable"
    return "gdpr" if reportable or _unsettled(incident, profile)("gdpr") else None


def no_awareness_note(incident: Incident, provisional: Sequence[ProvisionalDeadline]) -> str | None:
    counted = any(p.framework not in laws.WITHOUT_AWARENESS for p in provisional)
    return NO_AWARENESS_NOTE if incident.awareness_at is None and counted else None


@dataclass(frozen=True)
class ProvisionalDeadline:
    """The earliest a deadline can fall while no classification is confirmed."""

    framework: str
    deadline: Deadline
    anchor_event: str
    anchor_at: datetime
    method: str
    notice: str | None = None


def _dora_provisional_basis(limits: dora_clocks.DoraLimits, *, repeats: bool) -> str:
    soon, cap, law = limits.after_classification_hours, limits.after_awareness_hours, limits.law
    if repeats:
        return (
            f"As if they were confirmed as major right after the check: {soon} hours after classification, "
            f"and no later than {cap} hours after the last incident was detected unless that has passed "
            f"({law}, Article 5(1)(a) and Article 5(2))."
        )
    return (
        f"No later than {cap} hours from awareness, or {soon} hours after classification as major if that is "
        f"sooner ({law}, Article 5(1)(a)). If it is first classified as major after {cap} hours, {soon} "
        "hours after that classification (Article 5(2))."
    )


def _unsettled(incident: Incident, profile: dict) -> Callable[[str], bool]:
    """Whether a regime may still turn out reportable: one that applies while
    nobody has confirmed the classification, and after that one the decision
    left undecided, or found not reportable without a second person's check."""
    if incident.classification_confirmed_at is None:
        return applicability_service.assess(
            profile.get("entity_type"), profile.get("regimes") or (), profile.get("nis2_override_reason")
        ).applies
    return {
        *approval_service.contested_regimes(incident),
        *approval_service.undecided_regimes(incident),
    }.__contains__


@dataclass(frozen=True)
class DecideFirst:
    """A law with no deadline until someone decides, and nobody has."""

    regime: str
    since: datetime  # when the incident was detected
    text: str
    by: date | None = None  # the day a guideline wants the decision by


def decide_first(incident: Incident, profile: dict) -> DecideFirst | None:
    """What a firm is told that has no deadline before the decision: under
    the UK's rules, and under the PDPA unless no personal data was involved.
    No firm is under both."""
    profile = incident.regulatory_profile or profile
    if incident.status is IncidentStatus.CLOSED:
        return None
    unsettled, since = _unsettled(incident, profile), first_detected(incident)[1]
    if unsettled(UK_INCIDENT) and not _uk_pays(incident, profile):
        hours = uk_clocks.limits_for(since).after_decision_hours
        text = UK_DECIDE_NOTE.format(regime=law_name(UK_INCIDENT), hours=hours)
        return DecideFirst(UK_INCIDENT, since, text)
    if unsettled(PDPA) and incident.facts.get(PERSONAL_DATA) is not False:
        limits, by = pdpa_clocks.limits_for(since), pdpa_clocks.decide_by(since)
        text = PDPA_DECIDE_NOTE.format(
            days=limits.guideline_days, by=f"{by.day} {by:%B %Y}", limit=limits.days_after_decision
        )
        return DecideFirst(PDPA, since, text, by)
    return None


def _uk_pays(incident: Incident, profile: dict) -> bool:
    """Its 4 hours run. While nobody has said that payment services are not
    affected, the earlier limit stands."""
    return laws.provides_payment_services(profile) and incident.facts.get(PAYMENTS_AFFECTED) is not False


def _mas_provisional(
    incident: Incident, profile: dict, values: Mapping[str, Any] | None = None
) -> MasClock | None:
    """MAS's deadlines while nobody has settled whether MAS must be told."""
    profile = incident.regulatory_profile or profile
    if incident.status is IncidentStatus.CLOSED or not _unsettled(incident, profile)(MAS_INCIDENT):
        return None
    return _mas_clock(incident, profile, values)


def provisional_deadlines(incident: Incident, profile: dict) -> list[ProvisionalDeadline]:
    """Provisional deadlines for an open incident with no confirmed
    classification, soonest first, for every regime the profile says
    applies. What an unconfirmed run found does not hide a regime: only a
    confirmed decision can settle that one is not reportable. Once a
    decision is confirmed, two kinds of regime keep theirs: one it found not
    reportable whose second-person check is not settled (brief item C6), and
    one it left undecided because a fact was unknown.

    Only the deadlines that run from the incident itself are shown; the
    later ones run from a report being sent. DORA's initial notification
    runs from classification as major, which has not happened, so its outer
    limit for an incident classified in time is shown: 24 hours from
    awareness. Without an awareness time they run from detection. Under the
    UK's rules only payment services have one before the decision. MAS's all
    run from discovery, so all three are shown, and the phone call goes once
    it is recorded and checked: it is made before the decision. Repeat
    incidents (repeat_service) only count together since the check found
    them, so theirs is as if someone had confirmed them right then.
    """
    if incident.status is IncidentStatus.CLOSED:
        return []
    # Frozen at the first confirmation, or set on repeat incidents from the start.
    profile = incident.regulatory_profile or profile
    applies = _unsettled(incident, profile)
    found: list[ProvisionalDeadline] = []
    if applies(UK_INCIDENT) and _uk_pays(incident, profile):
        event, detected_at = first_detected(incident)
        first = uk_clocks.first_report_for_payment_services(detected_at)
        law = uk_clocks.limits_for(detected_at).law
        found.append(ProvisionalDeadline(UK_INCIDENT, first, event, detected_at, law))
    if mas := _mas_provisional(incident, profile):
        assert mas.anchor_event is not None and mas.anchor_at is not None  # _mas_clock sets both
        met = met_milestones(incident)
        found += [
            ProvisionalDeadline(MAS_INCIDENT, d, mas.anchor_event, mas.anchor_at, mas.method or "")
            for d in mas.deadlines
            if (MAS_INCIDENT, d.label) not in met
        ]
    if incident.awareness_at or incident.detected_at:
        found += _provisional_from_awareness(incident, profile, applies)
    found = [replace(p, deadline=replace(p.deadline, provisional=True)) for p in found]
    return sorted(found, key=lambda p: p.deadline.due_at)


def _provisional_from_awareness(
    incident: Incident, profile: dict, applies: Callable[[str], bool]
) -> list[ProvisionalDeadline]:
    """Those of the EU's laws and the UK GDPR."""
    anchor_at = incident.awareness_at or incident.detected_at
    assert anchor_at is not None  # the caller looked
    anchor_event = "awareness" if incident.awareness_at else "detection"
    member_state = profile.get("member_state")
    found: list[ProvisionalDeadline] = []
    if applies("dora") and incident.combines is not None:
        found_at = ensure_utc(incident.created_at)
        dora = compute_dora_clock(anchor_at, found_at, member_state=member_state)
        basis = _dora_provisional_basis(dora_clocks.limits_for(anchor_at, member_state), repeats=True)
        initial = Deadline("Initial notification", dora.deadlines[0].due_at, basis)
        found.append(ProvisionalDeadline("dora", initial, "repeat_check", found_at, dora.method or ""))
    elif applies("dora"):
        limits = dora_clocks.limits_for(anchor_at, member_state)
        due_at = anchor_at + timedelta(hours=limits.after_awareness_hours)
        initial = Deadline("Initial notification", due_at, _dora_provisional_basis(limits, repeats=False))
        found.append(ProvisionalDeadline("dora", initial, anchor_event, anchor_at, limits.method))
    if applies("nis2"):
        clock = compute_nis2_clock(
            anchor_at,
            detected_at=incident.detected_at,
            member_state=member_state,
            trust_services_affected=_trust_services_affected(profile, incident.facts),
        )
        # A computed clock always has these; the class allows clocks without.
        event = (clock.anchor_event or anchor_event) if incident.awareness_at else "detection"
        found.extend(
            ProvisionalDeadline(
                "nis2", d, event, clock.anchor_at or anchor_at, clock.method or "", clock.notice
            )
            for d in clock.deadlines
            if not d.provisional  # the final report runs from the notification being sent
        )
    if applies("gdpr"):
        gdpr = compute_gdpr_clock(anchor_at, member_state=member_state)
        found.extend(
            ProvisionalDeadline("gdpr", d, anchor_event, anchor_at, gdpr.method or "") for d in gdpr.deadlines
        )
    return found


def first_reports_due(provisional: list[ProvisionalDeadline]) -> list[ProvisionalDeadline]:
    """The soonest provisional deadline of each regime, which the sign-off
    reminders count down to. Two that fall together are one: a single
    message is enough to have someone settle them."""
    first: dict[str, ProvisionalDeadline] = {}
    for item in provisional:  # soonest first
        first.setdefault(item.framework, item)
    by_time: dict[datetime, ProvisionalDeadline] = {}
    for item in first.values():
        by_time.setdefault(item.deadline.due_at, item)
    return list(by_time.values())
