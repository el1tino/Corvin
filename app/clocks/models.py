from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime


@dataclass(frozen=True)
class Deadline:
    """One statutory due date, with the reasoning kept alongside it.

    `provisional=True` means the deadline was projected from an earlier
    stage's own deadline because that stage hasn't actually been filed yet
    (e.g. DORA's intermediate report is "72 hours from the initial
    notification": until the initial notification is actually sent, we
    show a provisional estimate and replace it once the real timestamp is
    recorded).
    """

    label: str
    due_at: datetime
    basis: str
    provisional: bool = False
    # Weekend and holiday rule (2025/301 Article 5(4) and (5)): where the
    # deadline would have fallen before it moved, and the reason it moved
    # or did not. Shown next to the deadline.
    original_due_at: datetime | None = None
    adjustment: str | None = None
    # When the time limit started running: the reminder halfway through it
    # (REMINDER_STAGES "half") falls midway between this and due_at.
    starts_at: datetime | None = None


@dataclass
class FrameworkClock:
    framework: str
    deadlines: list[Deadline] = field(default_factory=list)
    # Where the clock comes from (brief item C1), filled in by the service
    # that has the records: the recorded event it runs from and when, the
    # classification ruleset version, the regulatory profile version, and
    # the legal rule that sets the time limits.
    anchor_event: str | None = None
    anchor_at: datetime | None = None
    rule_version: str | None = None
    profile_version: int | None = None
    method: str | None = None


@dataclass
class DoraClock(FrameworkClock):
    capped_by_24h_rule: bool = False
    # Classified as major more than 24h after awareness: the initial
    # notification is due 4h after classification (2025/301 Article 5(2)).
    classified_after_24h: bool = False


@dataclass
class Nis2Clock(FrameworkClock):
    # Whose law sets the clock (brief item C7): "FI", or "directive".
    jurisdiction: str = "directive"
    authority: str | None = None
    # Shown on screen when the clock had to fall back: the country is not
    # set, its national law is not encoded, or a time it needs is missing.
    notice: str | None = None


@dataclass
class GdprClock(FrameworkClock):
    data_subject_notification_required: bool = False


@dataclass
class UkClock(FrameworkClock):
    # The day the final report is due as a rule, and the last day it can be
    # put off to. None for the short report, or before it is resolved.
    final_due: date | None = None
    final_at_most: date | None = None


@dataclass
class MasClock(FrameworkClock):
    # The day the final report is due unless MAS allows a later one.
    final_due: date | None = None
