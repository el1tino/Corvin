"""MAS's Incident Reporting Template, version 1.1 of 9 April 2026, which a
firm in Singapore fills in and sends through MAS-Tx (circular
MAS/TCRS/2025/08, paragraph 7).

Part A is the initial report. Part B completes it for the final one, and what
is known of it may go into the initial report already. The numbers, names and
lists to choose from are the template's own. Part C, the technical traces of a
cyber attack, stays on MAS's own file (docs/limitations.md).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from . import form
from .form import NO, YES, AnswerError, FormField

VERSION = "version 1.1 of 9 April 2026"
REPORTS = ("mas_initial", "mas_final")

OPEN, RESOLVED, CLOSED = "Open", "Resolved", "Closed"
OTHERS = "Others"
NOT_APPLICABLE = "Not Applicable"
RELEVANT = "Relevant Incident"
OUTAGE, CYBER = "Outage of IT System", "Signs of Cyber-Attack"

# Each with the template's own examples.
TYPES = {
    OUTAGE: "core banking systems, ATMs, payment systems such as EFTPOS, CTS, GIRO, MEPS+ or CLS",
    CYBER: "account compromise, intrusion, website defacement, malware, denial of service",
    "Theft or Loss of Information": "sensitive, important or customer information stolen or missing from "
    "business locations",
    OTHERS: "unavailability of service providers",
    "Unavailability of Infrastructure or Work Premises": "power blackout, telecommunication links down, fire "
    "in an office building",
    "Financial": "liquidity risk events",
    "Unavailability of Staff": "infectious diseases, physical attack, long MRT breakdowns",
}
TRIGGERS = (
    RELEVANT,
    "Publicly Noticeable Incident",
    "Cybersecurity Incident in Respect of a CII or Interconnected with the CII",
    OTHERS,
)
PLANS = (
    "Disaster Recovery Plan (DRP)",
    "Business Continuity Plan (BCP)",
    "Contingency Funding Plan (CFP)",
    NOT_APPLICABLE,
)
DISCOVERY = (
    "Informed by Threat Actor",
    "Reported by Third Party Service Provider",
    "Reported by Customer",
    "Informed by Another FI",
    "External/Internal Audit",
    "Monitoring Service (e.g., Security Operations Centre)",
    "Reported by Staff",
    OTHERS,
)
DISRUPTIONS = (
    "Availability Loss: Total",
    "Availability Loss: Partial/Intermittent",
    "Integrity Loss: Information Manipulation",
    "Integrity Loss: Information Corruption",
    "Integrity Loss: Information Destruction",
    "Confidentiality Loss",
    OTHERS,
)
SERVICES = (
    "Banking - Cash withdrawal",
    "Banking - Consumer loan",
    "Banking - Corporate loan",
    "Banking - Deposit-taking",
    "Banking - Treasury",
    "Banking - Private banking and wealth management",
    "Banking - Investment banking or corporate finance",
    "Banking - Trade services",
    "Payment Services - Cross-border funds transfer",
    "Payment Services - Domestic funds transfer",
    "Payment Services - Credit/debit card payments",
    "Payment Services - E-wallet payments/prepaid card payments",
    "Insurance - Claims servicing (including surrender)",
    "Insurance - Policy renewal and servicing",
    "Insurance - Policy inception",
    "FMI - Derivatives trading, clearing, settlement and reporting",
    "FMI - Securities trading, clearing, settlement and depository",
    "FMI - Administering of benchmarks",
    "FMI - Payments clearing and settlement",
    OTHERS,
)
CAUSES = (
    "Capacity Management > Infrastructure",
    "Capacity Management > Hardware",
    "Capacity Management > Software",
    "Change Management > Configuration error",
    "Change Management > Patching",
    "Change Management > Procedural Lapse",
    "Change Management > System Implementation",
    "Change Management > System Migration",
    "Change Management > Testing",
    "Hardware > Hardware Fault",
    "Hardware > Maintenance",
    "Hardware > Performance Degradation",
    "Hardware > System Incompatibility",
    "Software > Application Fault",
    "Software > Maintenance",
    "Software > Performance Degradation",
    "Software > System Incompatibility",
    "Process / Control Failure > Human Error",
    "Process / Control Failure > Knowledge Gap",
    "Process / Control Failure > Procedural Lapse",
    "Cyber Attack > DDoS",
    "Cyber Attack > Insider Threat",
    "Cyber Attack > Ransomware",
    "Cyber Attack > Malware",
    "Cyber Attack > Social Engineering",
    "Cyber Attack > Web Application Attack",
    OTHERS,
)

# As many rows as the template's tables have.
SYSTEMS, ROOT_CAUSES = 10, 3


@dataclass(frozen=True)
class MasField(FormField):
    """Kinds of this form's own: "amount" (Singapore dollars), "percent",
    "actions" (a date on every line) and "portal" (left to MAS's own file)."""

    number: str = ""  # on the template
    section: str = ""  # its heading in a report; `part` is the larger one
    group: str = ""  # a row of one of the tables

    @property
    def title(self) -> str:
        return self.name if self.group else f"{self.number} {self.name}"

    @property
    def label(self) -> str:
        return f"{self.group}, {self.name}" if self.group else self.title

    @property
    def heading(self) -> str:
        return f"{self.number} {self.group}" if self.group else self.section

    @property
    def completes(self) -> bool:
        """Whether only the final report has to have it."""
        return not self.number.startswith("A")


def _section(part: str, section: str, *fields: MasField) -> tuple[MasField, ...]:
    return tuple(replace(f, part=part, section=section) for f in fields)


def _rows(name: str, key: str, count: int, *fields: MasField) -> tuple[MasField, ...]:
    return tuple(
        replace(f, key=f"{key}{n}.{f.key}", group=f"{name} {n}") for n in range(1, count + 1) for f in fields
    )


_A1, _A2 = "A1. Reporting details", "A2. Incident details"
_B1, _B2 = "B1. Incident details", "B2. Impact assessment"
_B3, _C = "B3. Incident closure", "C. Indicators of Compromise (IOCs)"
_SECOND = "there is a second contact"

FIELDS: tuple[MasField, ...] = (
    *_section(
        _A1,
        "A1.1 Reporting Financial Institution (FI)",
        MasField("fi_name", "FI Name", "given", number="A1.1.1"),
        MasField("fi_code", "FI Code", "given", number="A1.1.2"),
    ),
    *_section(
        _A1,
        "A1.2 FI Contact Details",
        MasField("contact_name", "Primary contact: full name", "given", number="A1.2.1(b)"),
        MasField("contact_email", "Primary contact: email", "given", number="A1.2.1(c)"),
        MasField("contact_phone", "Primary contact: phone number", "given", number="A1.2.1(d)"),
        MasField("contact_role", "Primary contact: designation", "given", number="A1.2.1(e)"),
        MasField("contact_department", "Primary contact: department", "given", number="A1.2.1(f)"),
        MasField("second_name", "Alternate contact: full name", "given", _SECOND, number="A1.2.1(b)"),
        MasField("second_email", "Alternate contact: email", "given", _SECOND, number="A1.2.1(c)"),
        MasField("second_phone", "Alternate contact: phone number", "given", _SECOND, number="A1.2.1(d)"),
        MasField("second_role", "Alternate contact: designation", "given", _SECOND, number="A1.2.1(e)"),
        MasField("second_department", "Alternate contact: department", "given", _SECOND, number="A1.2.1(f)"),
    ),
    *_section(
        _A2,
        "A2.1 Incident",
        MasField(
            "status",
            "Incident Status",
            "choice",
            number="A2.1.1",
            choices=(OPEN, RESOLVED, CLOSED),
            help="Follows from the times of resolution and closure under B1.3, unless you choose another.",
        ),
        MasField("incident_id", "Incident ID", "given", number="A2.1.2"),
        MasField("title", "Incident Title", "given", number="A2.1.3"),
        MasField("type", "Incident Type", "choices", number="A2.1.4", choices=tuple(TYPES)),
        MasField(
            "type_other",
            "Incident Type, details of 'Others'",
            "line",
            f"the type includes '{OTHERS}'",
            number="A2.1.4",
        ),
        MasField(
            "description",
            "Incident Description",
            "text",
            number="A2.1.5",
            help="What happened, what it affects (services, customers, a service provider by name), and "
            "whether operations or services are disrupted widely. List other firms of your group that it "
            "affects. Bring it up to date for the final report.",
        ),
        MasField(
            "triggers",
            "Incident Reporting Trigger(s)",
            "choices",
            number="A2.1.6",
            choices=TRIGGERS,
            help="The second is only for the largest banks (D-SIBs) and owners of critical information "
            "infrastructure (CII), the third only for those owners.",
        ),
        MasField(
            "triggers_other",
            "Incident Reporting Trigger(s), details of 'Others'",
            "line",
            f"the triggers include '{OTHERS}'",
            number="A2.1.6",
            help="The rule that makes you report it.",
        ),
    ),
    *_section(
        _A2,
        "A2.2 Initial Responses",
        MasField(
            "taken",
            "Actions Taken",
            "text",
            number="A2.2.1",
            help="What you have done so far.",
        ),
        MasField(
            "plans",
            "Activation of DRP/BCP/CFP",
            "choices",
            number="A2.2.2",
            choices=PLANS,
            help="Plans that are activated or likely to be.",
        ),
        MasField("planned", "Actions Planned", "text", number="A2.2.3", help="What you will do next."),
        MasField(
            "public",
            "Public Reaction",
            "text",
            number="A2.2.4",
            help="Complaints, media queries, news and social media posts so far, and whether media or public "
            "attention is likely. 'None' if none.",
        ),
    ),
    *_section(
        _A2,
        "A2.3 Date/Time of Incident",
        MasField("notified", "Date and Time of Notification to MAS", "given", number="A2.3.1"),
        MasField("discovered", "Date and Time of Discovery", "given", number="A2.3.2"),
    ),
    *_section(
        _B1,
        "B1.1 Incidents",
        MasField(
            "discovery",
            "Incident Discovery Method",
            "choice",
            number="B1.1.1",
            choices=DISCOVERY,
            help="How, or through whom, it was found.",
        ),
        MasField(
            "discovery_other",
            "Incident Discovery Method, details of 'Others'",
            "line",
            f"the method is '{OTHERS}'",
            number="B1.1.1",
        ),
    ),
    *_section(
        _B1,
        "B1.2 Changes Since Previous Report",
        MasField(
            "comms",
            "Comms Issued",
            "text",
            number="B1.2.1",
            help="What you told whom, when and how: customers, media and industry bodies, and your own staff "
            "and management. 'None' if nothing.",
        ),
        MasField(
            "bodies",
            "Bodies Notified",
            "text",
            number="B1.2.2",
            help="Other authorities in Singapore, your home supervisor and your head office. 'None' if none.",
        ),
        MasField(
            "chronology",
            "Detailed chronological event",
            "text",
            number="B1.2.3",
            help="Step by step, with times: whom you escalated it to, who was involved, and who approved "
            "which interim measure and why. The timeline on the incident page has the times Corvin knows.",
        ),
    ),
    *_section(
        _B1,
        "B1.3 Date/Time of Incident",
        MasField(
            "occurred",
            "Date and Time Incident Occurred",
            "time",
            number="B1.3.1",
            help="When it began. That can be before anyone noticed.",
        ),
        MasField(
            "resolved",
            "Date and Time of Resolution",
            "time",
            "it is resolved",
            number="B1.3.2",
            help="When services and operations were restored.",
        ),
        MasField(
            "closed",
            "Date and Time of Closure",
            "time",
            "it is closed",
            number="B1.3.3",
            help="When you closed the incident.",
        ),
    ),
    *_section(
        _B2,
        "B2.1 Severity Rating",
        MasField(
            "severity",
            "FI Severity",
            "line",
            "it is an IT or cyber incident",
            number="B2.1.1",
            help="Your own rating, out of how many levels: SEV 2 out of 5.",
        ),
    ),
    *_section(
        _B2,
        "B2.2 Services and Resources",
        *_rows(
            "Affected system",
            "system",
            SYSTEMS,
            MasField(
                "name",
                "System Name",
                "line",
                number="B2.2.1",
                help="A critical system in the sense of the notice.",
            ),
            MasField("disruption", "Disruption Type", "choice", number="B2.2.1", choices=DISRUPTIONS),
            MasField(
                "downtime",
                "Unscheduled Downtime",
                "line",
                number="B2.2.1",
                help="With its unit: 3 hours 20 minutes.",
            ),
            MasField(
                "service",
                "Service Name",
                "line",
                number="B2.2.1",
                help="The service that depends on this system.",
            ),
            MasField("service_type", "Service Type", "choice", number="B2.2.1", choices=SERVICES),
            MasField(
                "users",
                "Number of Users",
                "count",
                number="B2.2.1",
                help="Users of the service that it affected. An estimate if you have no count.",
            ),
            MasField("users_pct", "% of Users", "percent", number="B2.2.1"),
            MasField("transactions", "Number of Transactions", "count", number="B2.2.1", help="0 if none."),
            MasField("value", "Transaction Value (SGD)", "amount", number="B2.2.1", help="0 if none."),
            MasField(
                "notes",
                "Notes/Remarks",
                "line",
                f"the disruption or the service type is '{OTHERS}', or there is more to say",
                number="B2.2.1",
            ),
        ),
    ),
    *_section(
        _B2,
        "B2.3 Impact",
        MasField("loss", "Financial Loss Amount (SGD)", "amount", number="B2.3.1", help="0 if none."),
        MasField(
            "market",
            "Financial and Market Impact",
            "text",
            number="B2.3.2",
            help="On trading, on liquidity, withdrawals of funds. 'None' if none.",
        ),
        MasField(
            "reputation",
            "Reputational Impact",
            "text",
            number="B2.3.3",
            help="Judged by complaints, media enquiries, news and social media.",
        ),
        MasField(
            "stakeholders",
            "Stakeholders' Impact",
            "text",
            number="B2.3.4",
            help="On retail and corporate customers, and on operators, settlement institutions and service "
            "providers.",
        ),
        MasField(
            "regulatory",
            "Regulatory Assessment",
            "text",
            number="B2.3.5",
            help="Whether the incident led to a breach of any of MAS's requirements.",
        ),
    ),
    *_section(
        _B3,
        "B3.1 Root Cause",
        *_rows(
            "Root cause",
            "cause",
            ROOT_CAUSES,
            MasField(
                "type",
                "Cause Type",
                "choice",
                number="B3.1.1",
                choices=CAUSES,
                help="MAS's template explains each one, on its sheet (B3.1.1) Cause Type.",
            ),
            MasField("description", "Cause Description", "text", number="B3.1.1"),
            MasField("supply_chain", "Supply Chain Related?", "yesno", number="B3.1.1"),
            MasField(
                "third_party",
                "Name of Third Party / Subcontractor",
                "line",
                "it is supply chain related",
                number="B3.1.1",
            ),
        ),
    ),
    *_section(
        _B3,
        "B3.2 Lessons and Remediation",
        MasField("lessons", "Lesson Description", "text", number="B3.2.1(a)"),
        MasField(
            "interim",
            "Remedial Action(s): interim measures",
            "actions",
            "there were any",
            number="B3.2.1(b)",
            help="One on each line, starting with its target date: 2027-05-01 Watch the system at night.",
        ),
        MasField(
            "remedial",
            "Remedial Action(s): longer-term remediation",
            "actions",
            number="B3.2.1(b)",
            help="What prevents such an incident in future. One action on each line, starting with its "
            "target date: 2027-05-01 Test every change under load.",
        ),
    ),
    *_section(
        _C,
        _C,
        MasField("traces", "Indicators of Compromise (IOCs)", "portal", number="C1.1"),
    ),
)
BY_KEY = {f.key: f for f in FIELDS}
ASKED = tuple(f for f in FIELDS if f.kind not in ("given", "portal"))


def choice_groups(field: FormField) -> list[tuple[str, list[tuple[str, str]]]]:
    """The types with their examples, the long lists by the first part of
    their answers."""
    if field.key == "type":
        return [("", [(kind, f"{kind} (e.g. {example})") for kind, example in TYPES.items()])]
    separator = {CAUSES: " > ", SERVICES: " - "}.get(field.choices)
    return form.grouped(field.choices, separator) if separator else [("", [(c, c) for c in field.choices])]


# --- what a person typed -------------------------------------------------------------


_CLEANERS: dict[str, form.Cleaner] = {
    **form.CLEANERS,
    "amount": form.amount,
    "percent": form.percent,
    "actions": form.actions,
}


def clean(key: str, value: Any) -> Any:
    """The answer to one field as Corvin stores it, or None for no answer."""
    found = BY_KEY.get(key)
    if found is None or found not in ASKED:
        raise AnswerError(f"{key[:40]} is not a field to fill in on the MAS form")
    return form.clean(found, value, _CLEANERS)


# --- as the form writes it -----------------------------------------------------------

_SINGAPORE = ZoneInfo("Asia/Singapore")


def time_text(moment: datetime | None) -> str | None:
    """The date and the time as in the template's examples, "1 Apr 2025" and
    "1:30 PM", in the time MAS reads."""
    if moment is None:
        return None
    local = moment.astimezone(_SINGAPORE)
    return f"{local.day} {local:%b %Y}, {local.hour % 12 or 12}:{local:%M %p} (Singapore time)"


def answer_text(field: FormField, value: Any) -> str | None:
    """A stored answer as it goes on the form."""
    if value is None or value == []:
        return None
    if field.kind == "time":
        return time_text(datetime.fromisoformat(value))
    if isinstance(value, bool):
        return YES if value else NO
    if field.kind == "percent":
        return f"{value}%"
    return "; ".join(value) if isinstance(value, list) else str(value)


# --- on paper ------------------------------------------------------------------------

# What ties the final report to the initial one, and what it brings up to date.
_AGAIN = ("fi_name", "fi_code", "status", "incident_id", "description")

_HOW = {
    "time": "date and time in Singapore",
    "count": "whole number",
    "amount": "Singapore dollars",
    "percent": "percent, 0 to 100",
    "yesno": "yes or no",
    "actions": "one action on each line, with its target date",
}


def blank_lines(stage: str, known: Mapping[str, str]) -> str:
    """The form to fill in by hand, with what is `known` in advance. The
    final report has what the initial one did not ask, and what changes."""
    final = stage == REPORTS[1]
    out: list[str] = []
    heading = ""
    for field in FIELDS:
        row = field.group.rpartition(" ")[2]
        if field.kind == "portal" or field.completes != final and not (final and field.key in _AGAIN):
            continue
        if row not in ("", "1"):
            continue
        if field.heading != heading:
            heading = field.heading
            kind = field.group.removesuffix(" 1")
            out += [*([""] if out else []), f"## {field.number} {kind}" if row else f"## {heading}"]
            if row:
                out.append(f"Copy this part for each other {kind.lower()}.")
        how = _HOW.get(field.kind) or ("choose" if field.choices else "fill in")
        if field.key in ("notified", "discovered"):
            how = _HOW["time"]
        out += form.on_paper(field, known.get(field.key), how)
    return "\n".join(out)
