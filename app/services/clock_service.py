"""Bridges a confirmed ClassificationRun to the pure app.clocks functions.

Deadlines are only computed, and only shown as authoritative, for a
framework whose *confirmed* classification result is "reportable". An
unconfirmed engine recommendation must never start a statutory clock.

DORA's intermediate and final clocks, and the NIS2 final report, run from
an earlier report actually being sent, so they are anchored on the moment a
human recorded a draft as submitted (Draft.submitted_at). Until that
happens they are projected off the previous stage's due date and flagged as
provisional. DORA's final report runs from the latest intermediate report,
since an updated intermediate report restarts it.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.orm import object_session

from ..clocks import (
    Deadline,
    DoraClock,
    GdprClock,
    Nis2Clock,
    compute_dora_clock,
    compute_gdpr_clock,
    compute_nis2_clock,
)
from ..models import ClassificationRun, CustomerConfig, Incident
from ..models.customer_config import SINGLETON_ID
from .working_day_service import weekend_rule_for

FrameworkClock = DoraClock | Nis2Clock | GdprClock

FRAMEWORK_STAGES = {
    "dora": ["dora_initial", "dora_intermediate", "dora_final"],
    "nis2": ["nis2_early_warning", "nis2_notification", "nis2_final"],
    "gdpr": ["gdpr_article_33"],
}

# Which clock milestone each draft stage answers. Labels repeat across
# frameworks ("Final report"), so a milestone is identified by its
# (framework, label) pair, never by the label alone.
STAGE_DEADLINE_LABEL = {
    "dora_initial": "Initial notification",
    "dora_intermediate": "Intermediate report",
    "dora_final": "Final report",
    "nis2_early_warning": "Early warning",
    "nis2_notification": "Incident notification",
    "nis2_final": "Final report",
    "gdpr_article_33": "Supervisory authority notification",
}

_STAGE_BY_MILESTONE = {
    (framework, STAGE_DEADLINE_LABEL[stage]): stage
    for framework, stages in FRAMEWORK_STAGES.items()
    for stage in stages
}


@dataclass(frozen=True)
class OpenDeadline:
    """A statutory milestone not yet met, with the draft stage that meets it."""

    framework: str
    stage: str
    deadline: Deadline


def _submissions(incident: Incident, stage: str) -> list[datetime]:
    return [d.submitted_at for d in incident.drafts if d.stage.value == stage and d.submitted_at is not None]


def _earliest_submission(incident: Incident, stage: str) -> datetime | None:
    """The first time this stage reached the authority, for clocks that run
    from the first report (a later correction does not restart them)."""
    times = _submissions(incident, stage)
    return min(times) if times else None


def _latest_submission(incident: Incident, stage: str) -> datetime | None:
    """The most recent submission, for DORA's final report: one month after
    "the latest updated intermediate report" (2025/301 Article 5(1)(c))."""
    times = _submissions(incident, stage)
    return max(times) if times else None


def compute_incident_clocks(
    incident: Incident, confirmed_run: ClassificationRun | None
) -> dict[str, FrameworkClock]:
    if confirmed_run is None or incident.awareness_at is None:
        return {}

    def reportable(framework: str) -> bool:
        return confirmed_run.results.get(framework, {}).get("result") == "reportable"

    clocks: dict[str, FrameworkClock] = {}

    if reportable("dora") and incident.classification_confirmed_at:
        # The weekend and holiday rule follows the current settings (member
        # state, entity type), read through the incident's own session.
        session = object_session(incident)
        config = session.get(CustomerConfig, SINGLETON_ID) if session is not None else None
        clocks["dora"] = compute_dora_clock(
            awareness_at=incident.awareness_at,
            classification_at=incident.classification_confirmed_at,
            initial_notification_sent_at=_earliest_submission(incident, "dora_initial"),
            intermediate_report_sent_at=_latest_submission(incident, "dora_intermediate"),
            weekend_rule=weekend_rule_for(config),
        )
    if reportable("nis2"):
        clocks["nis2"] = compute_nis2_clock(
            awareness_at=incident.awareness_at,
            incident_notification_sent_at=_earliest_submission(incident, "nis2_notification"),
        )
    if reportable("gdpr"):
        clocks["gdpr"] = compute_gdpr_clock(
            awareness_at=incident.awareness_at,
            high_risk_to_individuals=bool(incident.facts.get("breach_likely_high_risk_to_individuals")),
        )
    return clocks


def met_milestones(incident: Incident) -> set[tuple[str, str]]:
    """(framework, label) of every milestone a submitted draft has met."""
    return {
        (draft.framework, STAGE_DEADLINE_LABEL[draft.stage.value])
        for draft in incident.drafts
        if draft.submitted_at is not None
    }


def outstanding_deadlines(incident: Incident, clocks: dict[str, FrameworkClock]) -> list[OpenDeadline]:
    """Milestones still to meet, soonest first.

    A milestone whose notification was recorded as submitted is met and
    drops out, so it can no longer be reported as due or overdue.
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
