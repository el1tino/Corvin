"""What the dashboard shows: for each incident, how urgent it is and what a
person has to do next, plus the at-a-glance counts and the filtered views.

Kept out of the templates and the route so every rule here is a plain
function a test can call with models and a fixed "now".
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from ..models import ClassificationRun, Incident, IncidentStatus
from . import clock_service, incident_service
from .clock_service import OpenDeadline

DUE_SOON = timedelta(hours=24)

# Values of the dashboard's ?view= parameter, in tab order.
VIEWS = {
    "open": "All open",
    "overdue": "Overdue",
    "due_soon": "Due within 24h",
    "signoff": "Awaiting sign-off",
    "unclassified": "Not classified",
    "closed": "Closed",
}
DEFAULT_VIEW = "open"


@dataclass(frozen=True)
class NextAction:
    label: str
    # urgent: a deadline has passed; action: a person must act; info: nothing
    # required yet; done: nothing left to do.
    tone: str


@dataclass
class DashboardRow:
    incident: Incident
    frameworks: dict[str, dict]
    nearest: OpenDeadline | None
    next_action: NextAction
    is_overdue: bool
    is_due_soon: bool

    @property
    def is_open(self) -> bool:
        return self.incident.status is not IncidentStatus.CLOSED

    @property
    def needs_signoff(self) -> bool:
        latest = incident_service.latest_classification_run(self.incident)
        return self.is_open and latest is not None and not latest.is_confirmed

    @property
    def is_unclassified(self) -> bool:
        return self.is_open and not self.incident.classification_runs


@dataclass(frozen=True)
class Summary:
    open: int
    overdue: int
    due_soon: int
    signoff: int
    unclassified: int
    closed: int


def _framework_badges(run: ClassificationRun | None) -> dict[str, dict]:
    if run is None:
        return {}
    return {fw: r for fw, r in run.results.items() if r["result"] != "not_reportable"}


def next_action(incident: Incident, nearest: OpenDeadline | None, now: datetime) -> NextAction:
    """The one thing a person should do next for this incident."""
    if incident.status is IncidentStatus.CLOSED:
        return NextAction("Closed", "done")

    latest = incident_service.latest_classification_run(incident)
    if latest is None:
        return NextAction("Run classification", "action")
    if latest.facts_snapshot != incident.facts:
        return NextAction("Facts changed: re-run classification", "action")
    if not latest.is_confirmed:
        return NextAction("Confirm classification", "action")

    if not any(r["result"] == "reportable" for r in latest.results.values()):
        return NextAction("Nothing to notify; close when resolved", "info")
    if nearest is None:
        if incident.awareness_at is None:
            return NextAction("Set the awareness time to start the clocks", "action")
        return NextAction("All notifications submitted", "done")

    milestone = f"{nearest.framework.upper()} {nearest.deadline.label.lower()}"
    has_draft = any(d.stage.value == nearest.stage for d in incident.drafts)
    verb = "Submit" if has_draft else "Draft"
    tone = "urgent" if nearest.deadline.due_at < now else "action"
    return NextAction(f"{verb} {milestone}", tone)


def build_row(incident: Incident, now: datetime) -> DashboardRow:
    confirmed = incident_service.latest_confirmed_run(incident)
    latest = incident_service.latest_classification_run(incident)
    clocks = clock_service.compute_incident_clocks(incident, confirmed)
    nearest = clock_service.nearest_deadline(incident, clocks)
    is_open = incident.status is not IncidentStatus.CLOSED
    overdue = bool(is_open and nearest and nearest.deadline.due_at < now)
    return DashboardRow(
        incident=incident,
        frameworks=_framework_badges(confirmed or latest),
        nearest=nearest,
        next_action=next_action(incident, nearest, now),
        is_overdue=overdue,
        is_due_soon=bool(is_open and nearest and not overdue and nearest.deadline.due_at - now <= DUE_SOON),
    )


def urgency_key(row: DashboardRow) -> tuple[int, float]:
    """Sort key: overdue first (most overdue on top), then the nearest
    deadline, then incidents waiting on a person, then everything else.
    Within the last two groups, newest first."""
    if row.nearest is not None:
        return (0 if row.is_overdue else 1, row.nearest.deadline.due_at.timestamp())
    created = -row.incident.created_at.timestamp()
    if row.next_action.tone == "action":
        return (2, created)
    return (3, created)


def summarize(rows: list[DashboardRow]) -> Summary:
    open_rows = [r for r in rows if r.is_open]
    return Summary(
        open=len(open_rows),
        overdue=sum(r.is_overdue for r in open_rows),
        due_soon=sum(r.is_due_soon for r in open_rows),
        signoff=sum(r.needs_signoff for r in open_rows),
        unclassified=sum(r.is_unclassified for r in open_rows),
        closed=len(rows) - len(open_rows),
    )


def filter_rows(rows: list[DashboardRow], view: str) -> list[DashboardRow]:
    predicates = {
        "open": lambda r: r.is_open,
        "overdue": lambda r: r.is_overdue,
        "due_soon": lambda r: r.is_due_soon,
        "signoff": lambda r: r.needs_signoff,
        "unclassified": lambda r: r.is_unclassified,
        "closed": lambda r: not r.is_open,
    }
    keep = predicates.get(view, predicates[DEFAULT_VIEW])
    selected = [r for r in rows if keep(r)]
    if view == "closed":
        return sorted(selected, key=lambda r: r.incident.created_at, reverse=True)
    return sorted(selected, key=urgency_key)


def relative_due(due_at: datetime, now: datetime) -> str:
    """'in 3h 20m' or 'overdue by 2d 4h', to the two largest units."""
    delta = due_at - now
    overdue = delta.total_seconds() < 0
    seconds = int(abs(delta.total_seconds()))
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    if days:
        span = f"{days}d {hours}h" if hours else f"{days}d"
    elif hours:
        span = f"{hours}h {minutes}m" if minutes else f"{hours}h"
    elif minutes:
        span = f"{minutes}m"
    else:
        span = "under a minute"
    return f"overdue by {span}" if overdue else f"in {span}"
