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
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from ..clocks import (
    Deadline,
    DoraClock,
    GdprClock,
    Nis2Clock,
    compute_dora_clock,
    compute_gdpr_clock,
    compute_nis2_clock,
)
from ..clocks import dora as dora_clocks
from ..clocks.utils import ensure_utc
from ..laws import law_name
from ..models import Approval, ClassificationRun, DraftStatus, Incident, IncidentStatus
from . import applicability_service, approval_service
from .working_day_service import weekend_rule

FrameworkClock = DoraClock | Nis2Clock | GdprClock

# The recorded event each clock runs from.
ANCHOR_LABELS = {
    "classified_as_major": "classified as major",
    "awareness": "awareness",
    "detection": "detection",
    "earliest": "the earlier of detection and awareness",
    "repeat_check": "the check that found these incidents",
}

FRAMEWORK_STAGES = {
    "dora": ["dora_initial", "dora_intermediate", "dora_final"],
    "nis2": ["nis2_early_warning", "nis2_notification", "nis2_final"],
    "gdpr": ["gdpr_article_33"],
}

# Messages with no number of hours, so no clock (duty_service.py).
CLIENT_NOTICE, WITHDRAWAL, DELAY_NOTICE = "dora_clients", "dora_withdrawal", "dora_delay"
INDIVIDUALS = "gdpr_individuals"
NOTICES = (CLIENT_NOTICE, WITHDRAWAL, DELAY_NOTICE, INDIVIDUALS)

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
    CLIENT_NOTICE: "Notice to clients",
    WITHDRAWAL: "Notice that it is not major",
    DELAY_NOTICE: "Notice of a delay",
    INDIVIDUALS: "Notice to the people affected",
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


def dora_classified_as_major_at(incident: Incident) -> datetime | None:
    """When a person first confirmed a classification that found the
    incident a major ICT-related incident under DORA. The initial
    notification runs from this moment (2025/301 Article 5(1)(a)), not from
    the first confirmation of any kind: an incident first judged not
    reportable and later found major gets its 4 hours from the later call.
    If it was found major, then not, then major again, the earliest call
    counts, which is the earlier and safer deadline."""
    times = [
        run.confirmed_at
        for run in incident.classification_runs
        if run.is_confirmed
        and run.confirmed_at is not None
        and run.results.get("dora", {}).get("result") == "reportable"
    ]
    return min(times) if times else None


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
    times: dict[str, datetime] | None = None,
) -> dict[str, FrameworkClock]:
    """The deadline clocks of the confirmed classification. `profile` and
    `times` (detected_at, awareness_at) stand in for the incident's own, to
    see what a change would do before it is made (brief item C6)."""
    times = times or {}
    awareness_at = times.get("awareness_at", incident.awareness_at)
    detected_at = times.get("detected_at", incident.detected_at)
    if confirmed_run is None or awareness_at is None:
        return {}

    def reportable(framework: str) -> bool:
        return confirmed_run.results.get(framework, {}).get("result") == "reportable"

    profile = profile if profile is not None else clock_profile(incident, confirmed_run)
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
            detected_at=detected_at,
            member_state=member_state,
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
        version = (confirmed_run.ruleset_versions or {}).get(framework)
        clock.rule_version = f"{framework}_v{version}" if version is not None else None
        clock.profile_version = profile.get("version")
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
    item C6), and that the authority did not reject (H1)."""
    found: dict[tuple[str, str], datetime] = {}
    for draft in incident.drafts:
        if (
            draft.submitted_at is not None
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
    times: dict[str, datetime] | None = None,
) -> list[DeadlineChange]:
    """What a new profile or new detection and awareness times would do to
    the deadlines still to meet: 'DORA initial notification: due 2026-03-14
    13:00 UTC, would be 2026-03-16 11:00 UTC'. Overdue ones count too."""
    current = outstanding_deadlines(incident, compute_incident_clocks(incident, confirmed_run))
    proposed = compute_incident_clocks(incident, confirmed_run, profile=profile, times=times)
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
PROVISIONAL_NOTE = (
    "No one has confirmed the classification yet, so no deadline clock runs. These are the earliest the "
    "deadlines can fall if the incident is reportable: provisional, not a confirmed legal deadline. "
    "Confirming the classification replaces them with the real clocks."
)
CHECK_PENDING_NOTE = (
    "The confirmed decision found these regimes not reportable, but a second person has not checked that "
    "decision yet, or disagreed with it. Until it is settled, these are the earliest the deadlines can fall "
    "if the regime is reportable after all: provisional, not a confirmed legal deadline."
)
UNDECIDED_NOTE = (
    "The confirmed classification left {regimes} undecided, because facts are missing. Until that is "
    "decided, these are the earliest the deadlines can fall if it is reportable: provisional, not a "
    "confirmed legal deadline. Add the facts, then run and confirm the classification again."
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
    awareness. Without an awareness time they run from detection. Repeat
    incidents (repeat_service) only count together since the check found
    them, so theirs is as if someone had confirmed them right then.
    """
    if incident.status is IncidentStatus.CLOSED:
        return []
    anchor_at = incident.awareness_at or incident.detected_at
    if anchor_at is None:
        return []
    anchor_event = "awareness" if incident.awareness_at else "detection"
    # Frozen at the first confirmation, or set on repeat incidents from the start.
    profile = incident.regulatory_profile or profile
    member_state = profile.get("member_state")
    if incident.classification_confirmed_at is not None:
        unsettled = {
            *approval_service.contested_regimes(incident),
            *approval_service.undecided_regimes(incident),
        }
        if not unsettled:
            return []
        applies: Callable[[str], bool] = unsettled.__contains__
    else:
        applies = applicability_service.assess(
            profile.get("entity_type"), profile.get("regimes") or (), profile.get("nis2_override_reason")
        ).applies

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
        clock = compute_nis2_clock(anchor_at, detected_at=incident.detected_at, member_state=member_state)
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
    found = [replace(p, deadline=replace(p.deadline, provisional=True)) for p in found]
    return sorted(found, key=lambda p: p.deadline.due_at)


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
