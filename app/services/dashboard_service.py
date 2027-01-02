"""What the dashboard shows: for each incident, how urgent it is and what a
person has to do next, plus the at-a-glance counts and the filtered views.

Kept out of the templates and the route so every rule here is a plain
function a test can call with models and a fixed "now".
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import ColumnElement, Select, func, or_, select, true
from sqlalchemy.orm import Session, selectinload

from ..laws import MAS_INCIDENT, law_name
from ..models import ClassificationRun, CustomerConfig, DraftStatus, Incident, IncidentStatus
from ..models.customer_config import SINGLETON_ID
from ..models.draft import DRAFTED
from ..schemas.facts import deciding_facts
from . import approval_service, clock_service, incident_service, profile_service
from .clock_service import OpenDeadline, ProvisionalDeadline

DUE_SOON = timedelta(hours=24)

# Values of the dashboard's ?view= parameter, in tab order.
VIEWS = {
    "open": "All open",
    "overdue": "Overdue",
    "due_soon": "Due within 24h",
    "signoff": "Awaiting sign-off",
    "unclassified": "Not classified",
    "closed": "Closed",
    # Closed by compliance while statutory deadlines were open (brief item
    # C4). Those deadlines stay live, so this is a register to work through.
    "exceptions": "Closed with exceptions",
}
DEFAULT_VIEW = "open"
PAGE_SIZE = 50
MAX_QUERY_LENGTH = 200


@dataclass(frozen=True)
class NextAction:
    label: str
    # urgent: a deadline has passed; action: a person must act; info: nothing
    # required yet; done: nothing left to do.
    tone: str
    # The section of the incident page where it is done ("" for the top).
    section: str = ""


@dataclass
class DashboardRow:
    incident: Incident
    frameworks: dict[str, dict]
    nearest: OpenDeadline | None
    next_action: NextAction
    is_overdue: bool
    is_due_soon: bool
    # The soonest provisional deadline of a regime nobody has settled (brief item C8). It
    # sorts the row but never counts as overdue or due soon: those are for
    # confirmed, statutory deadlines.
    provisional: ProvisionalDeadline | None = None

    @property
    def is_open(self) -> bool:
        return self.incident.status is not IncidentStatus.CLOSED

    @property
    def needs_signoff(self) -> bool:
        """Nobody has confirmed the newest classification, or the confirmed
        one is under review, for example after a second person disagreed."""
        latest = incident_service.latest_classification_run(self.incident)
        waits = latest is not None and not latest.is_confirmed
        return self.is_open and (waits or self.incident.review_opened_at is not None)

    @property
    def provisional_first(self) -> bool:
        """The provisional deadline falls before the statutory one, so it is
        shown and sorted first; an overdue statutory one stays on top."""
        if self.provisional is None or self.is_overdue:
            return False
        return self.nearest is None or self.provisional.deadline.due_at < self.nearest.deadline.due_at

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
    exceptions: int = 0


def _framework_badges(run: ClassificationRun | None) -> dict[str, dict]:
    if run is None:
        return {}
    return {fw: r for fw, r in run.results.items() if r["result"] not in ("not_reportable", "not_applicable")}


PHONE_MAS = "Phone MAS and record the call"


def _call_is_next(incident: Incident, provisional: ProvisionalDeadline | None) -> bool:
    """The hour for MAS's phone call runs, and nobody has recorded the call."""
    call = (MAS_INCIDENT, clock_service.STAGE_LABEL[clock_service.MAS_CALL])
    return (
        provisional is not None
        and (provisional.framework, provisional.deadline.label) == call
        and call not in clock_service.unchecked_milestones(incident)
    )


def next_action(
    incident: Incident,
    nearest: OpenDeadline | None,
    now: datetime,
    provisional: ProvisionalDeadline | None = None,
    settings_profile: dict | None = None,
) -> NextAction:
    """The one thing a person should do next for this incident."""
    duties = incident_service.open_duties(incident)
    if incident.status is IncidentStatus.CLOSED:
        if incident.closure_exception and nearest is not None:
            milestone = f"{law_name(nearest.framework)} {nearest.deadline.label.lower()}"
            tone = "urgent" if nearest.deadline.due_at < now else "action"
            return NextAction(f"Closed with an exception; {milestone} still open", tone, "drafts")
        if incident.closure_exception and (unsent := [d for d in duties if d.stage]):
            return NextAction(
                f"Closed with an exception; still open: {unsent[0].what}", "action", unsent[0].section
            )
        return NextAction("Closed", "done")

    # A confirmed decision under review after a material change (brief
    # item C3) comes first: its review has its own clock.
    if incident.review_due_at is not None:
        tone = "urgent" if incident.review_due_at < now else "action"
        if incident.fact_proposal:
            return NextAction("Review facts from a repeat alert", tone, "review")
        if approval_service.disagreed(incident):
            return NextAction("A second person disagreed: re-confirm it", tone, "review")
        return NextAction("Facts changed the classification: re-confirm it", tone, "review")

    # Before sign-off, urgent once the earliest provisional deadline passed.
    signoff = "urgent" if provisional is not None and provisional.deadline.due_at < now else "action"
    latest = incident_service.latest_classification_run(incident)
    if latest is None:
        return NextAction("Run classification", signoff, "classification")
    if deciding_facts(latest.facts_snapshot) != deciding_facts(incident.facts):
        return NextAction("Facts changed: re-run classification", signoff, "classification")
    if profile_service.run_is_behind(incident, latest):
        return NextAction("Profile corrected: re-run classification", "action", "classification")
    if not latest.is_confirmed and profile_service.run_is_outdated(incident, latest, settings_profile):
        return NextAction("Settings changed: re-run classification", signoff, "classification")
    if not latest.is_confirmed:
        if latest.results.get(MAS_INCIDENT, {}).get("result") == "reportable" and _call_is_next(
            incident, provisional
        ):
            return NextAction(PHONE_MAS, signoff, "mas-call")
        return NextAction("Confirm classification", signoff, "classification")
    # A "not reportable" decision waiting for a second person (brief item
    # C6), unless a statutory deadline falls before its provisional one. A law
    # with no deadline before the decision waits for one within a day: MAS is
    # phoned within the hour, whatever the PDPA turns out to want.
    decide_first = (
        nearest is None
        or (provisional is None and nearest.deadline.due_at - now > DUE_SOON)
        or (provisional is not None and provisional.deadline.due_at <= nearest.deadline.due_at)
    )
    if decide_first and approval_service.contested_regimes(incident):
        return NextAction("Check a decision", signoff, "checks")
    # The same for a regime the confirmed decision left undecided.
    if decide_first and (undecided := approval_service.undecided_regimes(incident)):
        regimes = " and ".join(law_name(f) for f in undecided)
        return NextAction(f"Decide {regimes}: facts are missing", signoff, "facts")

    reportable = any(r["result"] == "reportable" for r in latest.results.values())
    if incident_service.deadlines_unknown(incident):
        return NextAction("Set the awareness time to start the clocks", "action", "times")
    # Owed without undue delay: before everything but a deadline within a day
    # and the report that has to go out first.
    texts = [
        d
        for d in duties
        if d.stage and not (d.after and clock_service.earliest_submission(incident, d.after) is None)
    ]
    if texts and (nearest is None or nearest.deadline.due_at - now > DUE_SOON):
        return NextAction(texts[0].what, "action", texts[0].section)
    if not reportable:
        return NextAction("Nothing to notify; close when resolved", "info", "closing")
    if nearest is None:
        if duties:
            return NextAction(duties[0].what, "action", duties[0].section)
        return NextAction("All notifications submitted; close when resolved", "done", "closing")

    milestone = f"{law_name(nearest.framework)} {nearest.deadline.label.lower()}"
    tone = "urgent" if nearest.deadline.due_at < now else "action"
    if (nearest.framework, nearest.deadline.label) in clock_service.unchecked_milestones(incident):
        return NextAction("Check a recorded submission", tone, "checks")
    if nearest.stage == clock_service.MAS_CALL:
        return NextAction(PHONE_MAS, tone, "mas-call")
    # Where the stage's drafts are on the way to the authority (brief item H1).
    statuses = {d.status for d in incident.drafts if d.stage.value == nearest.stage}
    if DraftStatus.APPROVED in statuses:
        verb = "Send"
    elif statuses & set(DRAFTED):
        verb = "Approve"
    elif statuses:  # sent, but rejected by the authority or disputed by a second person
        verb = "Correct"
    else:
        verb = "Draft"
    return NextAction(f"{verb} {milestone}", tone, "drafts")


def build_row(incident: Incident, now: datetime, settings_profile: dict | None = None) -> DashboardRow:
    """settings_profile: today's settings, which decide the regimes of an
    incident nobody has confirmed yet. Left out, every regime counts."""
    confirmed = incident_service.latest_confirmed_run(incident)
    latest = incident_service.latest_classification_run(incident)
    clocks = clock_service.compute_incident_clocks(incident, confirmed)
    nearest = clock_service.nearest_deadline(incident, clocks)
    provisional = clock_service.provisional_deadlines(incident, settings_profile or {})
    soonest = provisional[0] if provisional else None
    # A deadline is live while the incident is open, and after a closure
    # with an exception, which leaves its deadlines standing.
    live = incident.status is not IncidentStatus.CLOSED or incident.closure_exception is not None
    overdue = bool(live and nearest and nearest.deadline.due_at < now)
    return DashboardRow(
        incident=incident,
        frameworks=_framework_badges(confirmed or latest),
        nearest=nearest,
        next_action=next_action(incident, nearest, now, soonest, settings_profile),
        is_overdue=overdue,
        is_due_soon=bool(live and nearest and not overdue and nearest.deadline.due_at - now <= DUE_SOON),
        provisional=soonest,
    )


def urgency_key(row: DashboardRow) -> tuple[int, float]:
    """Sort key: overdue first (most overdue on top), then the nearest
    deadline, statutory or provisional, then incidents waiting on a person,
    then everything else. Within the last two groups, newest first."""
    if row.provisional_first and row.provisional is not None:
        return (1, row.provisional.deadline.due_at.timestamp())
    if row.nearest is not None:
        return (0 if row.is_overdue else 1, row.nearest.deadline.due_at.timestamp())
    created = -row.incident.created_at.timestamp()
    if row.next_action.tone == "action":
        return (2, created)
    return (3, created)


def summarize(
    rows: list[DashboardRow], *, closed: int | None = None, exceptions: int | None = None
) -> Summary:
    """Counts for the tabs. `closed` and `exceptions` override the
    counts when closed incidents were counted in SQL instead of loaded as rows."""
    open_rows = [r for r in rows if r.is_open]
    if exceptions is None:
        exceptions = sum(not r.is_open and r.incident.closure_exception is not None for r in rows)
    return Summary(
        open=len(open_rows),
        overdue=sum(r.is_overdue for r in open_rows),
        due_soon=sum(r.is_due_soon for r in open_rows),
        signoff=sum(r.needs_signoff for r in open_rows),
        unclassified=sum(r.is_unclassified for r in open_rows),
        closed=len(rows) - len(open_rows) if closed is None else closed,
        exceptions=exceptions,
    )


def filter_rows(rows: list[DashboardRow], view: str) -> list[DashboardRow]:
    predicates = {
        "open": lambda r: r.is_open,
        "overdue": lambda r: r.is_overdue,
        "due_soon": lambda r: r.is_due_soon,
        "signoff": lambda r: r.needs_signoff,
        "unclassified": lambda r: r.is_unclassified,
        "closed": lambda r: not r.is_open,
        "exceptions": lambda r: not r.is_open and r.incident.closure_exception is not None,
    }
    keep = predicates.get(view, predicates[DEFAULT_VIEW])
    selected = [r for r in rows if keep(r)]
    if view in ("closed", "exceptions"):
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


def provisional_due(due_at: datetime, now: datetime) -> str:
    """'in 3h 20m' or 'passed 2d 4h ago': a provisional deadline is never
    called overdue, as it is not a confirmed legal deadline."""
    if due_at < now:
        return f"passed {relative_due(now, due_at).removeprefix('in ')} ago"
    return relative_due(due_at, now)


# --- search and paging --------------------------------------------------------


def search_clause(query: str) -> ColumnElement[bool]:
    """Case-insensitive match on what people remember an incident by. `%` and
    `_` in the query are matched literally, not as wildcards."""
    term = query.strip()[:MAX_QUERY_LENGTH]
    if not term:
        return true()
    return or_(
        Incident.title.icontains(term, autoescape=True),
        Incident.description.icontains(term, autoescape=True),
        Incident.source_system.icontains(term, autoescape=True),
        Incident.source_reference.icontains(term, autoescape=True),
        Incident.id == term,
    )


@dataclass(frozen=True)
class Page:
    rows: list[DashboardRow]
    number: int
    pages: int
    total: int
    size: int = PAGE_SIZE

    @property
    def first_item(self) -> int:
        return (self.number - 1) * self.size + 1 if self.total else 0

    @property
    def last_item(self) -> int:
        return min(self.number * self.size, self.total)


@dataclass(frozen=True)
class DashboardData:
    page: Page
    summary: Summary
    has_any: bool  # any incident at all, before searching: drives the empty state


def _page_bounds(page: int, total: int) -> tuple[int, int, int]:
    """(page number clamped to what exists, number of pages, offset)."""
    pages = max(1, math.ceil(total / PAGE_SIZE))
    number = min(max(1, page), pages)
    return number, pages, (number - 1) * PAGE_SIZE


def _with_rows(stmt: Select[Incident]) -> Select[Incident]:
    return stmt.options(
        selectinload(Incident.classification_runs),
        selectinload(Incident.drafts),
        selectinload(Incident.approvals),
    )


def load_dashboard(db: Session, *, view: str, query: str, page: int, now: datetime) -> DashboardData:
    """Everything the dashboard shows, loading only what it needs.

    Open incidents are few and all of them feed the counts and the urgency
    order, so they are loaded in full. Closed ones accumulate without limit,
    so they are counted in SQL and only the requested page is loaded.
    """
    if view not in VIEWS:
        view = DEFAULT_VIEW
    match = search_clause(query)
    closed = Incident.status == IncidentStatus.CLOSED

    open_incidents = db.execute(_with_rows(select(Incident).where(~closed, match))).scalars().all()
    settings_profile = profile_service.from_config(db.get(CustomerConfig, SINGLETON_ID))
    open_rows = [build_row(incident, now, settings_profile) for incident in open_incidents]
    with_exception = closed & Incident.closure_exception.is_not(None)
    closed_total = db.scalar(select(func.count()).select_from(Incident).where(closed, match)) or 0
    exceptions_total = db.scalar(select(func.count()).select_from(Incident).where(with_exception, match)) or 0
    summary = summarize(open_rows, closed=closed_total, exceptions=exceptions_total)

    if view in ("closed", "exceptions"):
        where = closed if view == "closed" else with_exception
        total = closed_total if view == "closed" else exceptions_total
        number, pages, start = _page_bounds(page, total)
        newest_first = (
            _with_rows(select(Incident).where(where, match))
            .order_by(Incident.created_at.desc(), Incident.id.desc())
            .offset(start)
            .limit(PAGE_SIZE)
        )
        rows = [build_row(incident, now) for incident in db.execute(newest_first).scalars()]
    else:
        selected = filter_rows(open_rows, view)
        total = len(selected)
        number, pages, start = _page_bounds(page, total)
        rows = selected[start : start + PAGE_SIZE]

    # The empty state is for "no incidents at all", not "nothing matched".
    has_any = bool(open_incidents or closed_total) or db.scalar(select(Incident.id).limit(1)) is not None
    return DashboardData(Page(rows, number, pages, total), summary, has_any)
