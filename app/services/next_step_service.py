"""The top of the incident page: what is due next, what that is based on and
what is missing (brief section 9, Interface).

The dashboard's row for an incident already decides the next action and the
nearest deadline; this adds the basis and the gaps, so the page and the
dashboard can never disagree.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from ..laws import PDPA, law_name
from ..models import CustomerConfig, DraftStatus, Incident, IncidentStatus
from ..models.draft import DRAFTED
from ..schemas.facts import FACT_FIELDS, fields_of
from . import (
    approval_service,
    breach_service,
    clock_service,
    dashboard_service,
    duty_service,
    incident_service,
    mas_call_service,
)
from .dashboard_service import DashboardRow, NextAction
from .report_forms import BY_STAGE

FACT_LABELS = {f.name: f.label for f in FACT_FIELDS}
# The PDPA asks some of the GDPR's questions in its own words.
_PDPA_LABELS = {f.name: f.label for f in fields_of(law_name(PDPA))}
_FORM_ORDER = {f.name: i for i, f in enumerate(FACT_FIELDS)}
# Longer lists end in "and N more"; the page lists them all further down.
SHOWN = 3

OVERDUE = "overdue"
STATUTORY = "statutory"
PROVISIONAL = "provisional"


@dataclass(frozen=True)
class Gap:
    """Something the next step still needs, and the section to put it right."""

    text: str
    section: str


@dataclass(frozen=True)
class NextStep:
    action: NextAction
    missing: list[Gap]
    # Why, when the action is something else the law asks for (duty_service).
    why: str | None = None
    # None of these when no deadline is open.
    milestone: str | None = None
    due_at: datetime | None = None
    state: str | None = None  # OVERDUE, STATUTORY or PROVISIONAL
    basis: str | None = None
    # What it counts from. No event when that is not its law's first one: a
    # later report counts from an earlier report, or from the day it was
    # resolved, and the basis says which.
    anchor_event: str | None = None
    anchor_at: datetime | None = None


def fact_label(name: str, regime: str | None = None) -> str:
    own = _PDPA_LABELS if regime == PDPA else {}
    return own.get(name) or FACT_LABELS.get(name, name.replace("_", " "))


def in_form_order(names: Iterable[str]) -> list[str]:
    return sorted(names, key=lambda name: (_FORM_ORDER.get(name, len(_FORM_ORDER)), name))


def _listed(items: list[str]) -> str:
    """'a, b, c and 2 more'."""
    shown = ", ".join(items[:SHOWN])
    return f"{shown} and {len(items) - SHOWN} more" if len(items) > SHOWN else shown


def placeholder_name(marker: str) -> str:
    """'[PLACEHOLDER: reporting entity LEI]' as 'reporting entity LEI'."""
    return marker.removeprefix("[PLACEHOLDER: ").removesuffix("]")


def _form_gap(incident: Incident, stage: str, config: CustomerConfig | None) -> Gap | None:
    """What the official form still lacks for the report `stage`."""
    form = BY_STAGE.get(stage)
    run = incident_service.latest_confirmed_run(incident)
    if config is None or form is None or run is None:
        return None
    lacking = len(form.missing(incident, run, config, stage))
    if not lacking:
        return None
    return Gap(f"On the {form.name}: {lacking} answer{'' if lacking == 1 else 's'}", form.page)


def _gaps(incident: Incident, row: DashboardRow, profile: dict, config: CustomerConfig | None) -> list[Gap]:
    gaps: list[Gap] = []
    if incident.status is not IncidentStatus.CLOSED:
        if incident.awareness_at is None:
            if waits := clock_service.waits_for_awareness(incident, profile):
                held_up = "the GDPR deadline can't" if waits == "gdpr" else "no deadline can"
                gaps.append(Gap(f"The awareness time: without it {held_up} be worked out", "times"))
        elif incident.awareness_confirmed_by_id is None:
            gaps.append(Gap("A person's confirmation of the awareness time", "times"))
        if row.nearest is None and mas_call_service.state(incident, profile) == "call":
            gaps.append(
                Gap("The phone call to MAS, if this looks serious: it waits for no decision", "mas-call")
            )
        if not incident.facts:
            gaps.append(Gap("Facts about the incident: none are recorded yet", "facts"))
        latest = incident_service.latest_classification_run(incident)
        for framework, names in incident_service.missing_facts(latest).items():
            wanted = _listed([fact_label(name, framework) for name in in_form_order(names)])
            gaps.append(Gap(f"Facts that decide {law_name(framework)}: {wanted}", "facts"))
        for check in approval_service.blocking(incident):
            gaps.append(Gap(f"A second person's check: {approval_service.label(check)}", "checks"))
        for duty in incident_service.open_duties(incident):
            if duty.what != row.next_action.label:
                gaps.append(Gap(duty.what, duty.section))
        late = row.nearest.deadline.label if row.nearest and row.nearest.framework == "dora" else None
        if row.is_overdue and late and late not in duty_service.delays_told(incident):
            gaps.append(Gap("The authority must be told why the DORA report is late", "drafts"))
        if unwritten := breach_service.unwritten(incident, profile):
            gaps.append(Gap(f"For the breach register: {' and '.join(unwritten)}", "facts"))

    if row.nearest is not None:
        # The text on its way to the authority. No draft yet, or a draft
        # waiting only for approval or sending, is the next action itself.
        drafts = [d for d in incident.drafts if d.stage.value == row.nearest.stage]
        if not any(d.status is DraftStatus.APPROVED for d in drafts):
            if on_form := _form_gap(incident, row.nearest.stage, config):
                return [*gaps, on_form]
            waiting = [d for d in drafts if d.status in DRAFTED and d.placeholders]
            if waiting:
                newest = max(waiting, key=lambda d: (d.created_at, d.version))
                blanks = _listed([placeholder_name(m) for m in newest.placeholders])
                gaps.append(Gap(f"In the draft: {blanks}", f"draft-{newest.id}"))
    return gaps


def for_incident(
    incident: Incident, now: datetime, profile: dict, config: CustomerConfig | None = None
) -> NextStep:
    row = dashboard_service.build_row(incident, now, profile)
    gaps = _gaps(incident, row, profile, config)
    duties = incident_service.open_duties(incident)
    why = next((duty.why for duty in duties if duty.what == row.next_action.label), None)
    live = incident.status is not IncidentStatus.CLOSED or incident.closure_exception is not None

    # Whichever falls first: a statutory deadline, or the provisional one of
    # a regime nobody has settled.
    provisional = row.provisional
    nearest = row.nearest if live else None
    if nearest and not (provisional and provisional.deadline.due_at < nearest.deadline.due_at):
        clock = clock_service.compute_incident_clocks(
            incident, incident_service.latest_confirmed_run(incident)
        )[nearest.framework]
        starts_at = nearest.deadline.starts_at or clock.anchor_at
        return NextStep(
            action=row.next_action,
            missing=gaps,
            why=why,
            milestone=f"{law_name(nearest.framework)} {nearest.deadline.label.lower()}",
            due_at=nearest.deadline.due_at,
            state=OVERDUE if row.is_overdue else STATUTORY,
            basis=nearest.deadline.basis,
            anchor_event=clock.anchor_event if starts_at == clock.anchor_at else None,
            anchor_at=starts_at,
        )
    if provisional:
        return NextStep(
            action=row.next_action,
            missing=gaps,
            why=why,
            milestone=f"{law_name(provisional.framework)} {provisional.deadline.label.lower()}",
            due_at=provisional.deadline.due_at,
            state=PROVISIONAL,
            basis=provisional.deadline.basis,
            anchor_event=provisional.anchor_event,
            anchor_at=provisional.anchor_at,
        )
    return NextStep(action=row.next_action, missing=gaps, why=why)
