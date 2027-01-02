"""NIS2 (Directive 2022/2555) notification clocks, Article 23(4), as each
country's law sets them (brief item C7).

The Directive text:
- Early warning (point (a)): 24 hours from becoming aware.
- Incident notification (point (b)): 72 hours from becoming aware.
- For a trust service provider whose trust services are affected, both
  within 24 hours (last subparagraph).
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

Intermediate reports on request (point (c)) and progress reports for ongoing
incidents (point (e)) are not tracked.

Each rule has a version and the day it applies from; a change in the law is
a new version (start_dates.py). Where the clock runs from detection, the
detection time also decides which version governs, otherwise the awareness
time does.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime

from .models import Deadline, Nis2Clock
from .start_dates import in_force, legal_day, legal_zone
from .utils import add_calendar_month, add_hours, ensure_utc, months_text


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
    applies_from: date
    # The incident notification of a trust service provider whose trust
    # services are affected.
    trust_source: str
    trust_hours: int = 24
    version: int = 1
    final_months: int = 1

    @property
    def law(self) -> str:
        return self.legal_source

    @property
    def in_words(self) -> str:
        return (
            f"{self.early_warning_hours} and {self.notification_hours} hours from {self.anchor}, or "
            f"{self.trust_hours} for both if trust services are affected; "
            f"then {months_text(self.final_months)}"
        )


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
    applies_from=date(2024, 10, 18),
    trust_source="Article 23(4), last subparagraph",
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
    applies_from=date(2025, 4, 8),
    trust_source="section 11(5)",
)

DIRECTIVE_VERSIONS = (DIRECTIVE,)
JURISDICTIONS = {FINLAND.code: (FINLAND,)}


def _country(member_state: str | None) -> str:
    return (member_state or "").strip().upper()


def limits_in(member_state: str | None) -> tuple[Nis2Jurisdiction, ...]:
    """Every version of the rule Corvin follows for a country."""
    return JURISDICTIONS.get(_country(member_state), DIRECTIVE_VERSIONS)


def decided_at(
    member_state: str | None, awareness_at: datetime | None, detected_at: datetime | None
) -> datetime | None:
    """The moment that decides which version of the law governs an incident:
    detection where the country's law counts from it, otherwise awareness;
    the other one if that is not recorded."""
    national = JURISDICTIONS.get(_country(member_state))
    if national is not None and national[-1].anchor == "detection":
        return detected_at or awareness_at
    return awareness_at or detected_at


def _anchor(
    member_state: str | None, awareness_at: datetime, detected_at: datetime | None
) -> tuple[Nis2Jurisdiction, str, datetime, str | None]:
    """(rule, anchor event, anchor time, notice for the screen or None)."""
    country = _country(member_state)
    directive = in_force(DIRECTIVE_VERSIONS, legal_day(awareness_at, country))
    if not country:
        if detected_at is not None and detected_at < awareness_at:
            anchor_event, anchor_at = "earliest", detected_at
        else:
            anchor_event, anchor_at = "earliest", awareness_at
        return (
            directive,
            anchor_event,
            anchor_at,
            "The entity's country is not set in Settings, so this clock runs from the earlier of "
            "detection and awareness. Some countries (Finland) run it from detection.",
        )

    national = JURISDICTIONS.get(country)
    if national is None:
        return (
            directive,
            "awareness",
            awareness_at,
            f"National law for {country} is not encoded; this clock follows the Directive text.",
        )
    if detected_at is None:
        return (
            directive,
            "awareness",
            awareness_at,
            f"{national[-1].name} runs this clock from detection, but the detection time is not recorded, "
            "so it runs from awareness. Record the detection time.",
        )
    day, first = legal_day(detected_at, country), min(national, key=lambda rule: rule.applies_from)
    if day < first.applies_from:
        return (
            directive,
            "awareness",
            awareness_at,
            f"Detected before {first.legal_source.split(' (')[0]} took effect on "
            f"{first.applies_from.day} {first.applies_from:%B %Y}; this clock follows the Directive text.",
        )
    rule = in_force(national, day)
    return rule, rule.anchor, detected_at, None


def compute_nis2_clock(
    awareness_at: datetime,
    incident_notification_sent_at: datetime | None = None,
    *,
    detected_at: datetime | None = None,
    member_state: str | None = None,
    trust_services_affected: bool | None = False,
) -> Nis2Clock:
    """`trust_services_affected` is None while a trust service provider has
    not said: the earlier limit stands. Anyone else's is False."""
    awareness_at = ensure_utc(awareness_at)
    detected_at = ensure_utc(detected_at) if detected_at is not None else None
    rule, anchor_event, anchor_at, notice = _anchor(member_state, awareness_at, detected_at)
    start = {"detection": "detection", "awareness": "awareness", "earliest": "the earlier of the two"}[
        anchor_event
    ]
    early_name, notification_name, final_name = rule.report_names
    early_source, notification_source, final_source = rule.report_sources
    where = f"{rule.name}, " if rule.code else ""
    final_after = months_text(rule.final_months)
    zone = legal_zone(member_state)

    notification_hours, otherwise = rule.notification_hours, ""
    if trust_services_affected is not False:
        notification_hours, notification_source = rule.trust_hours, rule.trust_source
        if trust_services_affected is None:
            otherwise = f", {rule.notification_hours} hours if your trust services are not affected"
    notification_due = add_hours(anchor_at, notification_hours)
    if incident_notification_sent_at is not None:
        final = Deadline(
            label="Final report",
            due_at=add_calendar_month(incident_notification_sent_at, rule.final_months, zone=zone),
            basis=(
                f"{final_name}: {final_after} from the {notification_name} actually submitted "
                f"({where}{final_source})"
            ),
            starts_at=ensure_utc(incident_notification_sent_at),
        )
    else:
        final = Deadline(
            label="Final report",
            due_at=add_calendar_month(notification_due, rule.final_months, zone=zone),
            basis=(
                f"{final_name}: {final_after} from the {notification_name}'s due date "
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
                f"{notification_name}: {notification_hours} hours from {start} "
                f"({where}{notification_source}){otherwise}"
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
