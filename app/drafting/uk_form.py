"""The official form for reporting an operational incident to the FCA and the
PRA, used from 18 March 2027.

Which report needs a field is in the FCA Handbook, SUP 15 Annex 15.1R (the
detailed report, in three phases) and 15.2R (the short one). The names, the
answers to choose from and the covering form are in the regulators' Reporting
Fields Document, which the PRA's rules point to (Regulatory Reporting 25.6),
as it stands since 14 December 2026. What Corvin says about a field follows
that document and FCA FG26/3, chapters 6 and 7.

The regulators' online form fills in two fields itself and takes attachments;
Corvin leaves those three to it.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from typing import Any

from ..plain_text import sentence_case
from . import form
from .dora_form import is_lei
from .form import NO, YES, AnswerError, Entry, FormField

PHASES = ("uk_initial", "uk_intermediate", "uk_final")

OPEN, RESOLVED, CLOSED = "Open", "Resolved", "Closed"
DISRUPTION, DATA_LOSS = "Disruption", "Data loss"
THIRD_PARTY = "Third Party"
NOT_AVAILABLE = "N/A"
TRIGGERS = (
    "Safety and Soundness (PRA/FCA)",
    "Financial Stability (PRA/Bank of England)",
    "Disrupts Important Business Service (Bank of England)",
    "Policyholder Protection (PRA)",
    "Consumer Harm (FCA)",
    "Market Integrity (FCA)",
)

DISCOVERY = (
    "External - Actor Disclosure",
    "External - Authority / Agency",
    "External - Law Enforcement",
    "External - Third Party",
    "External - Customer / Client",
    "External - Peer / Competitor",
    "External - Audit",
    "External - Monitoring service",
    "External - Unrelated party",
    "External - Unknown",
    "Internal - Incident Response",
    "Internal - Security Operations Centre",
    "Internal - Existing Detection Technique",
    "Internal - Audit",
    "Internal - Staff",
    "Internal - Unknown",
    "Unknown",
    "Other - include in incident description",
)

FUNCTIONS = (
    "Benchmark Activities: Providing data in relation to a regulated Benchmark",
    "Benchmark Activities: Management of recognised Benchmark Activities",
    "Benchmark Activities: Administering a Benchmark",
    "Capital Markets & Investment: Asset management such as activities related to Recognised Investment "
    "Exchanges",
    "Capital Markets & Investment: Derivatives such as debenture trading",
    "Capital Markets & Investment: Trading portfolio such as credit broking and trading activities",
    "Clearing, Custody & Settlement: Custody services",
    "Clearing, Custody & Settlement: Settlement services",
    "Clearing, Custody & Settlement: Third-party operational services",
    "Clearing, Custody & Settlements: Asset servicing such as trading securities",
    "Clearing, Custody & Settlements: Cash such as commodity option and future",
    "Clearing, Custody & Settlements: Collateral mgmt. such as buy, sell or store crypto assets",
    "Clearing, Custody & Settlements: Corporate trust services",
    "Clearing, Custody & Settlements: Debt",
    "Clearing, Custody & Settlements: Delegated, sub-custody",
    "Clearing, Custody & Settlements: Derivatives (ETD, OTC Clear, Bilat)",
    "Clearing, Custody & Settlements: Equities",
    "Clearing, Custody & Settlements: FMI access for financial 3rd parties",
    "Clearing, Custody & Settlements: FX",
    "Clearing, Custody & Settlements: Money markets",
    "Clearing, Custody & Settlements: Omnibus Acts",
    "Clearing, Custody & Settlements: Primary",
    "Clearing, Custody & Settlements: Safekeeping",
    "Clearing, Custody & Settlements: Treasury, cash mgmt services",
    "Credit Rating Agencies",
    "Deposit Taking & Savings: Certificates of deposit",
    "Deposit Taking & Savings: Corporate deposits",
    "Deposit Taking & Savings: Retail current accounts",
    "Deposit Taking & Savings: Retail savings accounts, time accounts",
    "Deposit Taking & Savings: SME current accounts",
    "Deposit Taking & Savings: SME savings accounts",
    "FX swaps",
    "Insurance: Administrative services",
    "Insurance: Claims processing",
    "Insurance: Premium collection",
    "Insurance: Pricing",
    "Investment funds services",
    "Lending & Loan Servicing: Corporate lending",
    "Lending & Loan Servicing: Credit card merchant services",
    "Lending & Loan Servicing: Infrastructure lending",
    "Lending & Loan Servicing: Leasing",
    "Lending & Loan Servicing: Project finance",
    "Lending & Loan Servicing: Retail credit cards",
    "Lending & Loan Servicing: Retail mortgages, other secured (Auto)",
    "Lending & Loan Servicing: Retail unsecured personal lending",
    "Lending & Loan Servicing: SME lending (secured)",
    "Lending & Loan Servicing: Trade finance",
    "Payments: Lockbox services",
    "Payments: Merchant card services",
    "Payments: Single currency, FX",
    "Payments: Third-party operational services",
    "Payments: Wire transfers",
    "Payments: Cash services",
    "Payments: Payment services",
    "Payments: Settlement Services",
    "Repo",
    "Wholesale Funding Markets: Securities financing",
    "Wholesale Funding Markets: Securities lending",
    "Wholesale Funding Markets: Wholesale lending, borrowing",
    "Other",
)

DISRUPTIONS = (
    "Availability Loss - Total",
    "Availability Loss - Partial",
    "Availability Loss - Intermittent",
    "Availability Loss - Degradation",
    "Integrity Loss - Manipulation",
    "Integrity Loss - Corruption",
    "Integrity Loss - Destruction",
    "Confidentiality Loss - Unintended / Unauthorised disclosure",
    "Confidentiality Loss - Unauthorised acquisition",
)

PARTIES = (
    "Entities within group",
    "Business counterparties",
    "Other financial market participants",
    "Third party vendors or service providers",
    "Non-financial sectors",
    "Customers/consumers",
    "Vulnerable consumers",
    "General public",
    "None",
    "Other",
)

CAUSES = (
    "Cyber attack - Malware / Malicious Code",
    "Cyber attack - Ransomware",
    "Cyber attack - Business email Compromise",
    "Cyber attack - Botnet",
    "Cyber attack - Insider threat",
    "Cyber attack - Spam",
    "Cyber attack - Web application targeting",
    "Cyber attack - Phishing/Credential compromise",
    "Cyber attack - DDOS",
    "Cyber attack - Other",
    "Change - Testing",
    "Change - Patching",
    "Change - Procedural",
    "Change - Defect/Bug",
    "Change - Other change management",
    "3rd Party - Change",
    "3rd Party - Systems Issue",
    "3rd Party - Process / Control Failure",
    "3rd Party - Cyber Attack",
    "3rd Party - Other External Factors",
    "External Factors - Natural disaster / Fire / Weather",
    "External Factors - Geopolitical",
    "External Factors - Power Outage",
    "External Factors - Chemical",
    "External Factors - Infectious Disease",
    "External Factors - Market influences",
    "External Factors - Economic shock",
    "Theft - Insider",
    "Theft - External",
    "Hardware - Capacity / Database / Storage issue",
    "Hardware - Performance",
    "Hardware - Maintenance",
    "Hardware - Obsolescence",
    "Software - Compatibility",
    "Software - Configuration",
    "Software - management",
    "Software - Security settings",
    "Software - Network issue",
    "Software - Server issue",
    "Process design or execution - Unclear Roles and responsibilities",
    "Process design or execution - Notifications and alerts",
    "Process design or execution - Escalation of issues",
    "Process design or execution - Task hand-off",
    "Process controls - Status monitoring",
    "Process controls - Process documentation",
    "Process controls - Periodic review",
    "Process controls - Process ownership",
    "Human - Error",
    "Human - Intentional Acts of Sabotage",
    "Human - Physical / Mental Limitations",
    "Human - Communication, Coordination & Planning",
    "Human - Inadequate management oversight",
)

RESOURCES = (
    "People",
    "Property",
    "Technology - ICT (Information & Communication Technology) hardware",
    "Technology - OT (Operational Technology) hardware",
    "Technology - Software",
    "Information - Datastore",
    "Information - File-based data",
    "Information - Code",
    "Information - Third party library",
    "Information - Archived information",
)

PROPERTIES = (
    "Availability",
    "Integrity",
    "Confidentiality",
    "Authenticity",
    "Accountability",
    "Non-repudiation",
    "Reliability",
)

# The form lists each affected service on its own. Corvin takes this many.
SERVICES = 10

DETAILS, REFERENCES = "Reporting details", "Incident references"
INCIDENT, IMPACT, CLOSURE = "Incident details", "Impact assessment", "Incident closure"


@dataclass(frozen=True)
class UkField(FormField):
    """Kinds of this form's own: "expected" (a time still to come), "percent"
    (0 to 100), "hours", "lei" (or N/A), "actions" (a date on every line) and
    "portal" (left to the regulators' online form)."""

    part: str = ""
    # What the annexes say for the first report, the update, the final report
    # and the short report, in their own notation: M mandatory, O optional,
    # N not applicable, "-" sent in an earlier phase. The digit is their note:
    # 2 and 3, mandatory once the incident is resolved; 6, mandatory for
    # payment service providers. O* is optional while the incident is open and
    # goes away after that; "." is not on the form.
    rules: str = "M - - M"
    service: int = 0  # which affected service a repeated field is about

    @property
    def heading(self) -> str:
        return self.group or self.part

    @property
    def group(self) -> str:
        return f"Business service {self.service}" if self.service else ""

    @property
    def label(self) -> str:
        return f"{self.group}, {self.name}" if self.service else self.name

    def rule(self, stage: str, *, short: bool) -> str:
        return self.rules.split()[3 if short else PHASES.index(stage)]


def _part(part: str, *fields: UkField) -> tuple[UkField, ...]:
    return tuple(replace(f, part=part) for f in fields)


_GROUP = "the firm belongs to a group"
_SECOND = "there is a second contact"
_FROM_THIRD_PARTY = f"the origin is '{THIRD_PARTY}'"

_COVER = (
    *_part(
        DETAILS,
        UkField("firm_name", "Firm/FMI name", "given"),
        UkField("frn", "Firm Reference Number (FRN)", "given"),
        UkField("lei", "Legal Entity Identifier (LEI)", "given", only_if="the firm has one"),
        UkField("parent_name", "Name of ultimate parent undertaking", "given", only_if=_GROUP),
        UkField(
            "parent_frn",
            "Firm Reference Number (FRN) of ultimate parent undertaking",
            "given",
            only_if=f"{_GROUP} and its parent has one",
        ),
        UkField("contact_name", "Primary contact: name", "given"),
        UkField("contact_email", "Primary contact: email address", "given"),
        UkField("contact_phone", "Primary contact: phone number", "given"),
        UkField("contact_role", "Primary contact: job role", "given"),
        UkField("contact_department", "Primary contact: reporting department", "given"),
        UkField("second_name", "Alternate contact: name", "given", only_if=_SECOND),
        UkField("second_email", "Alternate contact: email address", "given", only_if=_SECOND),
        UkField("second_phone", "Alternate contact: phone number", "given", only_if=_SECOND),
        UkField("second_role", "Alternate contact: job role", "given", only_if=_SECOND),
        UkField("second_department", "Alternate contact: reporting department", "given", only_if=_SECOND),
    ),
    *_part(
        REFERENCES,
        UkField("incident_id", "Firm/FMI's internal ID for the incident", "given"),
        UkField(
            "authority_id",
            "Authority's internal ID for the incident",
            "given",
            only_if="the regulator has given one",
        ),
        UkField(
            "related",
            "Related authority Incident Reference: is the incident related to a previously reported "
            "incident?",
            "yesno",
        ),
        UkField(
            "related_id",
            "Authority's internal ID for the previously reported incident",
            "line",
            only_if="it is related to one",
        ),
        UkField("report_time", "Time of the report", "portal"),
    ),
)

# SUP 15 Annex 15.1R and 15.2R, row by row.
_MAIN = (
    *_part(
        INCIDENT,
        UkField("authority", "Authority receiving the report", "given", rules="M - - ."),
        UkField("status", "Status of the incident", "given", choices=(OPEN, RESOLVED, CLOSED)),
        UkField("trigger", "Trigger for reporting the incident", "given", choices=TRIGGERS),
        UkField(
            "psr",
            "Is this a notification under the Payment Services Regulations?",
            "given",
            rules="M - - .",
            choices=(YES, NO),
        ),
        UkField("type", "Type of incident", "given", choices=(DISRUPTION, DATA_LOSS)),
        UkField("title", "Incident title", "given"),
        UkField(
            "description",
            "Description of the incident",
            "text",
            help="What happened and how, for a reader who was not there. Add what you know of the cause "
            "and anything that no other field asks for. If you report again, bring it up to date.",
        ),
        UkField(
            "severity",
            "Firm/FMI severity rating",
            "choice",
            choices=("Low", "Medium", "High"),
            help="How far it was escalated. Low: the team affected handles it. Medium: crisis management "
            "was called in. High: the most senior crisis team leads.",
        ),
        UkField("detected", "Time of the detection", "given"),
        UkField(
            "planned",
            "Actions planned to recover",
            "text",
            rules="M - N M",
            help="How you will bring it under control and recover. If you report again, bring it up to date.",
        ),
        UkField(
            "taken",
            "Actions taken to recover",
            "text",
            help="What was done so far, and the main decisions. If you report again, bring it up to date.",
        ),
        UkField(
            "estimate",
            "Estimated time to resolve the incident",
            "expected",
            rules="O* O* N O*",
            help="Say under the planned actions how sure you are of it.",
        ),
        UkField(
            "public",
            "Public reaction to the incident",
            "text",
            rules="O O M .",
            help="Complaints, press and social media that could hurt the firm's reputation. 'None' if none.",
        ),
        UkField(
            "communication",
            "External communication issued",
            "text",
            rules="O2 O2 M .",
            help="What you told customers or the public, with links. 'None' if nothing.",
        ),
        UkField(
            "other_bodies",
            "Other regulatory bodies notified",
            "text",
            rules="O O M .",
            help="Authorities outside finance, in the UK and abroad: the data protection regulator, the "
            "National Cyber Security Centre, the police. 'None' if none.",
        ),
        UkField(
            "discovery",
            "Incident discovery method",
            "choice",
            rules="O2 M - .",
            choices=DISCOVERY,
            help="Who or what noticed it first.",
        ),
        UkField("resolved", "Time of the resolution", "given", rules="N3 N3 M N3"),
        UkField(
            "occurred",
            "Time of the occurrence",
            "time",
            rules="O O O .",
            help="When it began, if you know. That can be before anyone noticed.",
        ),
        UkField("duration", "Duration of the incident", "portal", rules="O O O ."),
    ),
)

_SERVICE = (
    *_part(
        IMPACT,
        UkField(
            "name",
            "Name of the business service affected",
            "line",
            rules="O2 M - .",
            help="As your firm calls it.",
        ),
        UkField(
            "function",
            "Type of business service affected (Function Category)",
            "choice",
            rules="O2 M - .",
            choices=FUNCTIONS,
        ),
        UkField("disruption", "Service disruption type", "choices", rules="O2 M - .", choices=DISRUPTIONS),
        UkField(
            "important",
            "Is the affected service classified as an Important Business Service under FCA, PRA or "
            "Bank of England rules?",
            "choice",
            rules="O2 M - .",
            choices=("Yes", "No", "Not Applicable"),
            help="'Not Applicable' is for a firm outside the operational resilience rules.",
        ),
        UkField(
            "tolerance",
            "What proportion of an impact tolerance has been used?",
            "percent",
            rules="O O M .",
            only_if="it is an important business service",
            help="In percent. 4 hours of a 24-hour tolerance is 16. In the final report: all that was used "
            "until the service was back.",
        ),
        UkField(
            "downtime",
            "Service downtime",
            "hours",
            rules="N3 N3 M .",
            help="In whole hours, from when people outside the firm could not use it fully until they could.",
        ),
        UkField(
            "customers",
            "Number of affected customers",
            "count",
            rules="N O6 M .",
            help="People and firms outside yours who use this service. An estimate is allowed.",
        ),
        UkField("customers_pct", "Percentage of service users affected", "percent", rules="N O6 M ."),
        UkField("transactions_pct", "Percentage of transactions affected", "percent", rules="N O6 M ."),
        UkField(
            "value",
            "Value of transactions affected",
            "count",
            rules="N O6 M .",
            help="In whole pounds. 0 if no transaction was disrupted.",
        ),
        UkField(
            "transactions",
            "Number of transactions affected",
            "count",
            rules="N O6 M .",
            help="0 if no transaction was disrupted.",
        ),
    ),
)

_AFTER = (
    *_part(
        IMPACT,
        UkField(
            "spread",
            "Level of geographic spread",
            "choice",
            rules="O2 M - .",
            choices=("Local", "Regional", "National", "Multi-jurisdictional", "Global"),
            help="Local: one town or city. Regional: part of a country. National: one country. "
            "Multi-jurisdictional: several. Global: most countries on several continents.",
        ),
        UkField(
            "parties",
            "Affected party type(s)",
            "choices",
            rules="O O M .",
            choices=PARTIES,
            help="Who the disruption reached directly.",
        ),
        UkField(
            "entities",
            "Related affected entities",
            "text",
            rules="O O M .",
            help="Other firms in your group that it affected, each by its FRN or else its LEI. 'N/A' if "
            "none.",
        ),
    ),
    *_part(
        CLOSURE,
        UkField(
            "cause",
            "Cause type",
            "choice",
            rules="O O M O",
            choices=CAUSES,
            help="The likely root cause at first, the confirmed one in the final report.",
        ),
        UkField(
            "origin",
            "Origin of the incident",
            "choice",
            rules="O M - O",
            choices=("Internal", "External", THIRD_PARTY, "Unknown", "Other"),
            help="Whose actions caused it. Internal: your own people or systems. Third Party: someone who "
            "provides a service to you. External: anyone else.",
        ),
        UkField("supplier", "If third party, third party provider name", "line", only_if=_FROM_THIRD_PARTY),
        UkField(
            "supplier_lei",
            "Third party provider Legal Entity Identifier",
            "lei",
            only_if=_FROM_THIRD_PARTY,
            help="'N/A' if it has none.",
        ),
        UkField(
            "closed",
            "Time of the closure",
            "time",
            rules="N N M .",
            help="When the review after the incident was done and its causes were known.",
        ),
        UkField("resources", "Type of resource affected", "choices", rules="N N M .", choices=RESOURCES),
        UkField(
            "properties",
            "Resource affected properties",
            "choices",
            rules="N N M .",
            choices=PROPERTIES,
            help="What those resources lost.",
        ),
        UkField(
            "lessons",
            "Describe the lesson identified",
            "text",
            rules="N N M .",
            help="What the review after the incident found, lesson by lesson.",
        ),
        UkField(
            "remedial",
            "Describe the remedial action being taken",
            "actions",
            rules="N N M .",
            help="One action on each line, starting with the date it will be done: 2027-05-01 Add a second "
            "data centre.",
        ),
        UkField("documents", "Any supplementary documents", "portal", rules="O O O O"),
    ),
)

_REPEATED = tuple(
    replace(f, key=f"service{n}.{f.key}", service=n) for n in range(1, SERVICES + 1) for f in _SERVICE
)
FIELDS: tuple[UkField, ...] = (*_COVER, *_MAIN, *_REPEATED, *_AFTER)
BY_KEY = {f.key: f for f in FIELDS}
ASKED = tuple(f for f in FIELDS if f.kind not in ("given", "portal"))


def service_keys(number: int) -> list[str]:
    return [f"service{number}.{f.key}" for f in _SERVICE]


def asked_for(rule: str, *, resolved: bool, pays: bool) -> bool | None:
    """Whether a report must have a field (True), may have it (None) or does
    not have it (False)."""
    if rule in ("M", "-"):
        return True
    if rule == "O2":
        return True if resolved else None
    if rule == "N3":
        return resolved
    if rule == "O6":
        return True if pays else None
    if rule == "O*":
        return False if resolved else None
    return None if rule == "O" else False


def choice_groups(field: FormField) -> list[tuple[str, list[tuple[str, str]]]]:
    """The long lists by the first part of their answers."""
    separator = {"cause": " - ", "function": ": ", "discovery": " - "}.get(field.key.rpartition(".")[2])
    if separator is None:
        return [("", [(c, c) for c in field.choices])]
    groups: dict[str, list[tuple[str, str]]] = {}
    for choice in field.choices:
        kind, found, label = choice.partition(separator)
        groups.setdefault(kind if found else "", []).append((choice, label if found else choice))
    return list(groups.items())


# --- what a person typed -------------------------------------------------------------


def clean(key: str, value: Any) -> Any:
    """The answer to one field as Corvin stores it, or None for no answer."""
    found = BY_KEY.get(key)
    if found is None or found not in ASKED:
        raise AnswerError(f"{key[:40]} is not a field to fill in on the FCA/PRA form")
    return form.clean(found, value, _CLEANERS)


def _percent(field: FormField, value: Any) -> int:
    share = form.whole_number(field, value)
    if share > 100:
        raise AnswerError("give a whole number from 0 to 100")
    return share


def _lei(_field: FormField, value: Any) -> str | None:
    code = "".join((form.written(value, 40) or "").split()).upper()
    if code in ("", NOT_AVAILABLE, "NA"):
        return NOT_AVAILABLE if code else None
    if not is_lei(code):
        raise AnswerError("this is not an LEI code. Write N/A if there is none")
    return code


_DATED = re.compile(r"(\d{4}-\d{2}-\d{2})[\s:,.-]+(\S.*)")


def _actions(_field: FormField, value: Any) -> str | None:
    """The form wants a date with each action."""
    done = []
    for line in (form.written(value, form.MAX_LENGTH["text"]) or "").splitlines():
        if not line.strip():
            continue
        found = _DATED.fullmatch(line.strip())
        try:
            when = date.fromisoformat(found[1]) if found else None
        except ValueError:
            when = None
        if found is None or when is None:
            raise AnswerError("start each line with the date it will be done, e.g. 2027-05-01 Add a server")
        done.append(f"{when}: {found[2]}")
    return "\n".join(done) or None


_CLEANERS: dict[str, form.Cleaner] = {
    **form.CLEANERS,
    "expected": form.any_time,
    "percent": _percent,
    "hours": form.whole_number,
    "lei": _lei,
    "actions": _actions,
}


# --- as the form writes it -----------------------------------------------------------


def time_text(moment: datetime | None) -> str | None:
    """ISO 8601 with the zone, as the form asks."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%MZ") if moment else None


def answer_text(field: FormField, value: Any) -> str | None:
    """A stored answer as it goes on the form."""
    if value is None or value == []:
        return None
    if field.kind in ("time", "expected"):
        return time_text(datetime.fromisoformat(value))
    if isinstance(value, bool):
        return YES if value else NO
    if field.kind == "percent":
        return f"{value}%"
    if field.kind == "hours":
        return f"{value} hour{'' if value == 1 else 's'}"
    return "; ".join(value) if isinstance(value, list) else str(value)


# --- a report ------------------------------------------------------------------------

# What a report says while the incident is not resolved. Once it is, a sent
# report with this line in it needs an update (services/duty_service.py).
STILL_OPEN = f"- **{BY_KEY['status'].lead}** {OPEN}"


def lines(entries: list[Entry]) -> str:
    """The form as text. What is empty for a reason is named at the end, so
    the reader can check it."""
    out = form.body(entries)
    empty: dict[str, list[str]] = {}
    for entry in entries:
        if entry.text is None and not entry.missing:
            empty.setdefault(entry.why, []).append(entry.field.label)
    if empty:
        out += ["", "## Fields left empty"]
        out += [f"- {sentence_case(why)}: {'; '.join(names)}" for why, names in empty.items()]
    return "\n".join(out)


# --- on paper ------------------------------------------------------------------------

# What ties the reports about one incident together, and what each later
# report brings up to date.
SAME_IN_EVERY_REPORT = ("firm_name", "frn", "incident_id", "authority_id")
UPDATED = ("status", "description", "planned", "taken")

_HOW = {
    "time": "UTC date and time",
    "expected": "UTC date and time",
    "count": "whole number",
    "percent": "percent, 0 to 100",
    "hours": "whole hours",
    "yesno": "yes or no",
    "lei": "LEI code, or N/A",
}


def blank_lines(stage: str, known: Mapping[str, str], *, short: bool) -> str:
    """The form to fill in by hand, with what is `known` in advance. A later
    report has what the earlier ones did not ask, and what changes."""
    out: list[str] = []
    heading = ""
    for found in FIELDS:
        rule = found.rule(stage, short=short)
        sent_before = rule == "-" and found.key not in (*SAME_IN_EVERY_REPORT, *UPDATED)
        if rule in ("N", ".") or sent_before or found.kind == "portal" or found.service > 1:
            continue
        if found.heading != heading:
            heading = found.heading
            out += [*([""] if out else []), f"## {'Business service affected' if found.service else heading}"]
            if found.service:
                out.append("Copy this part for each other service that is affected.")
        if rule in ("O", "O*", "O2", "O6") and not found.only_if:
            found = replace(found, only_if=_ON_PAPER[rule])
        elif rule == "N3":
            found = replace(found, only_if="it is resolved")
        how = _HOW.get(found.kind) or ("choose" if found.choices else "fill in")
        if found.key in ("detected", "resolved"):
            how = _HOW["time"]
        out += form.on_paper(found, known.get(found.key), how)
    return "\n".join(out)


_ON_PAPER = {
    "O": "you know it",
    "O*": "it is still open and you can tell",
    "O2": "you know it, or it is resolved",
    "O6": "you know it, or you provide payment services",
}
