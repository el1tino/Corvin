"""The deadline line on the incident page: what the deadlines run from, now,
and every report under every law, in order of time.

It adds nothing of its own. The points are the clocks and provisional
deadlines the page lists further down, so the two can't disagree.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime

from ..clocks.models import FrameworkClock
from ..laws import MAS_INCIDENT, law_name
from ..models import Incident
from . import clock_service
from .clock_service import ProvisionalDeadline

HAPPENED = "happened"
SENT = "sent"
NOW = "now"
OVERDUE = "overdue"
DUE = "due"
PROVISIONAL = "provisional"

_ANCHOR_LABEL = {
    "classified_as_major": "Classified as major",
    "awareness": "Became aware",
    "detection": "Detected",
    "earliest": "Detected or became aware",
    "repeat_check": "Repeat check",
    "found_reportable": "Found reportable",
    "recorded": "Recorded in Corvin",
    "discovery": "Found to be serious",
}


@dataclass(frozen=True)
class Point:
    label: str
    at: datetime
    state: str
    # A submission is recorded, but no second person has checked it yet.
    unchecked: bool = False


def _named(framework: str, milestone: str) -> str:
    return f"{law_name(framework)} {milestone.lower()}"


def for_incident(
    incident: Incident,
    clocks: Mapping[str, FrameworkClock],
    provisional: Sequence[ProvisionalDeadline],
    now: datetime,
) -> list[Point]:
    """The points in order, or none when no deadline is known. Now is left
    out once every report is sent."""
    sent_at = clock_service.met_at(incident)
    unchecked = clock_service.unchecked_milestones(incident)
    anchors: dict[tuple[str, datetime], Point] = {}
    points: list[Point] = []

    def runs_from(event: str | None, at: datetime | None) -> None:
        if event and at:
            anchors[event, at] = Point(_ANCHOR_LABEL.get(event, event), at, HAPPENED)

    for framework, clock in clocks.items():
        if clock.deadlines:
            runs_from(clock.anchor_event, clock.anchor_at)
        for d in clock.deadlines:
            key, label = (framework, d.label), _named(framework, d.label)
            if key in sent_at:
                points.append(Point(label, sent_at[key], SENT))
                continue
            state = OVERDUE if d.due_at < now else PROVISIONAL if d.provisional else DUE
            points.append(Point(label, d.due_at, state, unchecked=key in unchecked))
    for p in provisional:
        runs_from(p.anchor_event, p.anchor_at)
        key = (p.framework, p.deadline.label)
        points.append(Point(_named(*key), p.deadline.due_at, PROVISIONAL, unchecked=key in unchecked))
    # MAS is phoned before anyone decides.
    called = (MAS_INCIDENT, clock_service.STAGE_LABEL[clock_service.MAS_CALL])
    if called in sent_at and any(p.framework == MAS_INCIDENT for p in provisional):
        points.append(Point(_named(*called), sent_at[called], SENT))

    if not points:
        return []
    if any(p.state != SENT for p in points):
        points.append(Point("Now", now, NOW))
    return sorted([*anchors.values(), *points], key=lambda p: p.at)
