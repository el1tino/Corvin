"""NIS2 (Directive 2022/2555) notification clocks, Article 23(4), as each
country's law sets them (brief item C7).

The Directive text:
- Early warning (point (a)): 24 hours from becoming aware.
- Incident notification (point (b)): 72 hours from becoming aware.
- Final report (point (d)): one month after the *submission* of the
  incident notification. Until that submission is recorded, the final
  report is projected from the incident notification's own deadline and
  marked provisional.

National law can move the start. Finland's Cybersecurity Act 124/2025,
section 11(2), runs both from *detection*: "Ensi-ilmoitus on tehtävä 24
tunnin kuluessa merkittävän poikkeaman havaitsemisesta ja jatkoilmoitus 72
tunnin kuluessa merkittävän poikkeaman havaitsemisesta." Section 13: the
final report within a month of submitting the follow-up notification.

Only Finland and the Directive text are encoded. Another country's clock
follows the Directive and says that its national law is not encoded. With
no country set, the clock runs from the earlier of detection and awareness
and says so. Deadline labels stay the Directive's names, which the draft
stages key on; the national names are in each deadline's basis.

Intermediate reports on request (point (c)), progress reports for ongoing
incidents (point (e)) and the 24-hour follow-up for trust service providers
(Finland 11(5)) are not tracked.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime

from .models import Deadline, Nis2Clock
from .utils import add_calendar_month, add_hours, ensure_utc


@dataclass(frozen=True)
class Nis2Jurisdiction:
    """One country's NIS2 reporting rule."""

    code: str  # ISO 3166-1 alpha-2; "" for the Directive text
    name: str
    anchor: str  # "detection" or "awareness"
    early_warning_hours: int
    notification_hours: int
    # National names of the early warning, the incident notification and the final report.
    report_names: tuple[str, str, str]
    authority: str
    legal_source: str
    # Sections or articles for each of the three reports, in the same order.
    report_sources: tuple[str, str, str]
    effective_from: date


DIRECTIVE = Nis2Jurisdiction(
    code="",
    name="NIS2 Directive",
    anchor="awareness",
    early_warning_hours=24,
    notification_hours=72,
    report_names=("early warning", "incident notification", "final report"),
    authority="the CSIRT or, where applicable, the competent authority (Article 23(1))",
    legal_source="NIS2 Directive Article 23(4)",
    report_sources=("Article 23(4)(a)", "Article 23(4)(b)", "Article 23(4)(d)"),
    # Article 41(1): Member States apply their measures from 18 October 2024.
    # Not re-read against EUR-Lex in Phase 1 (it refuses automated access).
    effective_from=date(2024, 10, 18),
)

FINLAND = Nis2Jurisdiction(
    code="FI",
    name="Finland",
    anchor="detection",
    early_warning_hours=24,
    notification_hours=72,
    report_names=("ensi-ilmoitus", "jatkoilmoitus", "loppuraportti"),
    # Section 11(1): the supervisory authority, which passes notifications to
    # the CSIRT at Traficom at once (section 17).
    authority="the sector's supervisory authority (valvova viranomainen)",
    legal_source="Cybersecurity Act 124/2025 (Finland) sections 11 and 13",
    report_sources=("section 11(2)", "section 11(2)", "section 13"),
    # Section 47: the Act entered into force on 8 April 2025.
    effective_from=date(2025, 4, 8),
)

JURISDICTIONS = {FINLAND.code: FINLAND}


def jurisdiction_for(member_state: str | None) -> Nis2Jurisdiction:
    """The encoded rule for a country, or the Directive text."""
    return JURISDICTIONS.get((member_state or "").strip().upper(), DIRECTIVE)


def _anchor(
    member_state: str | None, awareness_at: datetime, detected_at: datetime | None
) -> tuple[Nis2Jurisdiction, str, datetime, str | None]:
    """(rule, anchor event, anchor time, notice for the screen or None)."""
    country = (member_state or "").strip().upper()
    if not country:
        if detected_at is not None and detected_at < awareness_at:
            anchor_event, anchor_at = "earliest", detected_at
        else:
            anchor_event, anchor_at = "earliest", awareness_at
        return (
            DIRECTIVE,
            anchor_event,
            anchor_at,
            "The entity's country is not set in Settings, so this clock runs from the earlier of "
            "detection and awareness. Some countries (Finland) run it from detection.",
        )

    rule = jurisdiction_for(country)
    if rule is DIRECTIVE:
        return (
            rule,
            "awareness",
            awareness_at,
            f"National law for {country} is not encoded; this clock follows the Directive text.",
        )
    if detected_at is None:
        return (
            DIRECTIVE,
            "awareness",
            awareness_at,
            f"{rule.name} runs this clock from detection, but the detection time is not recorded, so it "
            "runs from awareness. Record the detection time.",
        )
    if detected_at.date() < rule.effective_from:
        return (
            DIRECTIVE,
            "awareness",
            awareness_at,
            f"Detected before {rule.legal_source.split(' (')[0]} took effect on "
            f"{rule.effective_from.day} {rule.effective_from:%B %Y}; this clock follows the Directive text.",
        )
    return rule, rule.anchor, detected_at, None


def compute_nis2_clock(
    awareness_at: datetime,
    incident_notification_sent_at: datetime | None = None,
    *,
    detected_at: datetime | None = None,
    member_state: str | None = None,
) -> Nis2Clock:
    awareness_at = ensure_utc(awareness_at)
    detected_at = ensure_utc(detected_at) if detected_at is not None else None
    rule, anchor_event, anchor_at, notice = _anchor(member_state, awareness_at, detected_at)
    start = {"detection": "detection", "awareness": "awareness", "earliest": "the earlier of the two"}[
        anchor_event
    ]
    early_name, notification_name, final_name = rule.report_names
    early_source, notification_source, final_source = rule.report_sources
    where = "" if rule is DIRECTIVE else f"{rule.name}, "

    notification_due = add_hours(anchor_at, rule.notification_hours)
    if incident_notification_sent_at is not None:
        final = Deadline(
            label="Final report",
            due_at=add_calendar_month(ensure_utc(incident_notification_sent_at)),
            basis=(
                f"{final_name}: one month from the {notification_name} actually submitted "
                f"({where}{final_source})"
            ),
            starts_at=ensure_utc(incident_notification_sent_at),
        )
    else:
        final = Deadline(
            label="Final report",
            due_at=add_calendar_month(notification_due),
            basis=(
                f"{final_name}: one month from the {notification_name}'s due date "
                f"(provisional, not yet submitted; {where}{final_source})"
            ),
            provisional=True,
            starts_at=notification_due,
        )

    deadlines = [
        Deadline(
            label="Early warning",
            due_at=add_hours(anchor_at, rule.early_warning_hours),
            basis=f"{early_name}: {rule.early_warning_hours} hours from {start} ({where}{early_source})",
            starts_at=anchor_at,
        ),
        Deadline(
            label="Incident notification",
            due_at=notification_due,
            basis=(
                f"{notification_name}: {rule.notification_hours} hours from {start} "
                f"({where}{notification_source})"
            ),
            starts_at=anchor_at,
        ),
        final,
    ]
    return Nis2Clock(
        framework="nis2",
        deadlines=deadlines,
        anchor_event=anchor_event,
        anchor_at=anchor_at,
        method=rule.legal_source,
        jurisdiction=rule.code or "directive",
        authority=rule.authority,
        notice=notice,
    )
