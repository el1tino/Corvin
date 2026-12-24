"""The official form for DORA incident reports: Implementing Regulation (EU)
2025/302, Annex I (the numbered fields) and Annex II (what goes in each).

One list drives the page where people fill the form in, the check of what
they typed, the reports and the blank forms on paper. Which report needs a
field follows from its number: sections 1 and 2 belong to every report,
section 3 to the intermediate and final ones and section 4 to the final one.
`only_if` is the condition Annex II adds to that, in its own terms.

Two things follow the supervisors' operational instructions of 16 September
2026 rather than the letter of Annex II: field 3.17 is always filled in, and
field 3.25 says "excluding identity theft", where Annex II says both.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from pydantic import TypeAdapter, ValidationError

from ..plain_text import readable
from ..schemas.base import CLOCK_SKEW, Time

LAW = "Implementing Regulation (EU) 2025/302"
# Every amount in Corvin is in euros, so field 1.15 is too.
CURRENCY = "EUR"

SECTIONS = {
    1: "General information about the financial entity",
    2: "Content of the initial notification",
    3: "Content of the intermediate report",
    4: "Content of the final report",
}
# Stage: (field 1.1, the sections the report needs)
REPORTS = {
    "dora_initial": ("initial notification", (1, 2)),
    "dora_intermediate": ("intermediate report", (1, 2, 3)),
    "dora_final": ("final report", (1, 2, 3, 4)),
}
RECLASSIFIED = "major incident reclassified as non-major"
# What a withdrawal gives (Article 5): the type of report and the reasons,
# and which entity and incident they are about.
WITHDRAWAL_FIELDS = ("2.1", "2.10", "3.1")
# What ties the reports about one incident together.
SAME_IN_EVERY_REPORT = ("1.1", "1.2", "1.3", "2.1")

ENTITY_TYPES = (
    "credit institution",
    "payment institution",
    "exempted payment institution",
    "account information service provider",
    "electronic money institution",
    "exempted electronic money institution",
    "investment firm",
    "crypto-asset service provider",
    "issuer of asset-referenced tokens",
    "central securities depository",
    "central counterparty",
    "trading venue",
    "trade repository",
    "manager of alternative investment fund",
    "management company",
    "data reporting service provider",
    "insurance and reinsurance undertaking",
    "insurance intermediary, reinsurance intermediary and ancillary insurance intermediary",
    "institution for occupational retirement provision",
    "credit rating agency",
    "administrator of critical benchmarks",
    "crowdfunding service provider",
    "securitisation repository",
)
# The EEA, by ISO 3166 alpha-2 code (field 2.6).
COUNTRIES = {
    "AT": "Austria",
    "BE": "Belgium",
    "BG": "Bulgaria",
    "HR": "Croatia",
    "CY": "Cyprus",
    "CZ": "Czechia",
    "DK": "Denmark",
    "EE": "Estonia",
    "FI": "Finland",
    "FR": "France",
    "DE": "Germany",
    "GR": "Greece",
    "HU": "Hungary",
    "IS": "Iceland",
    "IE": "Ireland",
    "IT": "Italy",
    "LV": "Latvia",
    "LI": "Liechtenstein",
    "LT": "Lithuania",
    "LU": "Luxembourg",
    "MT": "Malta",
    "NL": "Netherlands",
    "NO": "Norway",
    "PL": "Poland",
    "PT": "Portugal",
    "RO": "Romania",
    "SK": "Slovakia",
    "SI": "Slovenia",
    "ES": "Spain",
    "SE": "Sweden",
}

YES, NO, NOT_AVAILABLE = "Yes", "No", "Information not available"
CYBER = "Cybersecurity-related"
OTHER = "Other"
NO_IMPACT = {
    group: f"no impact on {group}" for group in ("clients", "financial counterparts", "transactions")
}
# Field 3.12 asks one thing about each of three groups.
FIGURES = {
    group: (f"actual figures for {group} affected", f"estimates for {group} affected", NO_IMPACT[group])
    for group in NO_IMPACT
}
CRITERIA = (
    "clients, financial counterparts and transactions affected",
    "reputational impact",
    "duration and service downtime",
    "geographical spread",
    "data losses",
    "critical services affected",
    "economic impact",
)
ROOT_CAUSES = (
    "malicious actions: deliberate internal actions",
    "malicious actions: deliberate physical damage/manipulation/theft",
    "malicious actions: fraudulent actions",
    "process failure: insufficient monitoring or failure of monitoring and control",
    "process failure: insufficient/unclear roles and responsibilities",
    "process failure: ICT risk management process failure",
    "process failure: insufficient or failure of ICT operations and ICT security operations",
    "process failure: insufficient or failure of ICT project management",
    "process failure: inadequacy of internal policies, procedures and documentation",
    "process failure: inadequate ICT systems acquisition, development, and maintenance",
    "process failure: other",
    "system failure: hardware capacity and performance",
    "system failure: hardware maintenance",
    "system failure: hardware obsolescence/ageing",
    "system failure: software compatibility/configuration",
    "system failure: software performance",
    "system failure: network configuration",
    "system failure: physical damage",
    "system failure: other",
    "human error: omission",
    "human error: mistake",
    "human error: skills & knowledge",
    "human error: inadequate human resources",
    "human error: miscommunication",
    "human error: other",
    "external event: natural disasters/force majeure",
    "external event: third-party failures",
    "external event: other",
)
# The causes in 4.2 that field 4.3 asks more about, and its answers for each.
ROOT_CAUSE_DETAILS = {
    ROOT_CAUSES[3]: (
        "monitoring of policy adherence",
        "monitoring of third-party service providers",
        "monitoring and verification of remediation of vulnerabilities",
        "identity and access management",
        "encryption and cryptography",
        "logging",
    ),
    ROOT_CAUSES[5]: (
        "failure in specifying accurate risk tolerance levels",
        "insufficient vulnerability and threat assessments",
        "inadequate risk treatment measures",
        "poor management of residual ICT risks",
    ),
    ROOT_CAUSES[6]: (
        "vulnerability and patch management",
        "change management",
        "capacity and performance management",
        "ICT asset management and information classification",
        "backup and restore",
        "error handling",
    ),
    ROOT_CAUSES[9]: (
        "inadequate ICT systems acquisition, development, and maintenance",
        "insufficient or failure of software testing",
    ),
}
# Field 4.1 for the first part of an answer to 4.2.
_HIGH_LEVEL = {"system failure": "system failure / malfunction"}


@dataclass(frozen=True)
class FormField:
    number: str
    name: str  # as in Annex I
    # "given": Corvin fills it in from Settings, the facts or its own records.
    # Otherwise a person does: "line", "text", "count", "amount" (in euros),
    # "time", "yesno", "choice" (one), "choices" (any), "figures" (3.12) or
    # "countries" (2.6).
    kind: str
    only_if: str = ""
    choices: tuple[str, ...] = ()
    help: str = ""

    @property
    def section(self) -> int:
        return int(self.number[0])

    @property
    def title(self) -> str:
        return f"{self.number} {self.name}"


_GEOGRAPHY = "the threshold for 'Geographical spread' is met"
_DATA = "the criterion 'Data losses' is met"
_REPUTATION = "the criterion 'Reputational impact' is met"
_TRANSACTIONS = "any transaction was affected"
_GROUP = "the entity belongs to a group"
_OTHER_ENTITY = "the entity affected is not the one that reports"

FIELDS: tuple[FormField, ...] = (
    FormField("1.1", "Type of submission", "given"),
    FormField("1.2", "Name of the entity submitting the report", "given"),
    FormField("1.3", "Identification code of the entity submitting the report", "given"),
    FormField("1.4", "Type of financial entity affected", "given", choices=ENTITY_TYPES),
    FormField("1.5", "Name of the financial entity affected", "given", _OTHER_ENTITY),
    FormField("1.6", "LEI code of the financial entity affected", "given", _OTHER_ENTITY),
    FormField("1.7", "Primary contact person name", "given"),
    FormField("1.8", "Primary contact person email", "given"),
    FormField("1.9", "Primary contact person telephone", "given"),
    FormField("1.10", "Second contact person name", "given"),
    FormField("1.11", "Second contact person email", "given"),
    FormField("1.12", "Second contact person telephone", "given"),
    FormField("1.13", "Name of the ultimate parent undertaking", "given", _GROUP),
    FormField("1.14", "LEI code of the ultimate parent undertaking", "given", _GROUP),
    FormField("1.15", "Reporting currency", "given"),
    FormField("2.1", "Incident reference code assigned by the financial entity", "given"),
    FormField("2.2", "Date and time of detection of the major ICT-related incident", "given"),
    FormField("2.3", "Date and time of classification of the ICT-related incident as major", "given"),
    FormField(
        "2.4",
        "Description of the major ICT-related incident",
        "text",
        help="Possible causes, what it did so far and which systems it affected. If it touches a supplier or "
        "another financial entity, say which one, with its LEI or EUID code. Update it in later reports.",
    ),
    FormField(
        "2.5",
        "Classification criteria that triggered the incident report",
        "given",
        choices=CRITERIA,
    ),
    FormField(
        "2.6",
        "Materiality thresholds for the classification criterion 'Geographical spread'",
        "countries",
        _GEOGRAPHY,
        help="The other EEA countries affected. Your own country does not count.",
    ),
    FormField(
        "2.7",
        "Discovery of the major ICT-related incident",
        "choice",
        choices=(
            "IT Security",
            "staff",
            "internal audit",
            "external audit",
            "clients",
            "financial counterparts",
            "third-party provider",
            "attacker",
            "monitoring systems",
            "authority/agency/law enforcement body",
            "other",
        ),
        help="Who or what noticed it first.",
    ),
    FormField(
        "2.8",
        "Indication whether the major ICT-related incident originates from a third-party provider or another "
        "financial entity",
        "line",
        "it started at a third-party provider or another financial entity",
        help="In this order, with semicolons: legal name; LEI or EUID code; which of the two it is; anything "
        "else. Leave it empty if the incident started in-house.",
    ),
    FormField(
        "2.9",
        "Activation of business continuity plan, if activated",
        "yesno",
        help="Whether the business continuity response was formally activated.",
    ),
    FormField(
        "2.10",
        "Other relevant information",
        "text",
        "there is something the form does not ask for, or the incident is reclassified as non-major",
    ),
    FormField(
        "3.1",
        "Incident reference code provided by the competent authority",
        "given",
        "the authority gave one",
    ),
    FormField(
        "3.2",
        "Date and time of occurrence of the major ICT-related incident",
        "time",
        help="When it began, which can be before anyone noticed. For repeat incidents, when the last one "
        "began.",
    ),
    FormField(
        "3.3",
        "Date and time when services, activities or operations have been recovered",
        "given",
        "there was service downtime",
    ),
    FormField("3.4", "Number of clients affected", "given"),
    FormField("3.5", "Percentage of clients affected", "given"),
    FormField(
        "3.6",
        "Number of financial counterparts affected",
        "count",
        help="Those with a contract with you. Estimate it if you don't know.",
    ),
    FormField("3.7", "Percentage of financial counterparts affected", "given"),
    FormField(
        "3.8",
        "Impact on relevant clients or financial counterparts",
        "given",
        "relevant clients or financial counterparts are affected",
    ),
    FormField("3.9", "Number of affected transactions", "count", _TRANSACTIONS),
    FormField("3.10", "Percentage of affected transactions", "given", _TRANSACTIONS),
    FormField(
        "3.11",
        "Value of affected transactions",
        "amount",
        _TRANSACTIONS,
        help="In euros. The report gives it in thousands, as the form asks.",
    ),
    FormField(
        "3.12",
        "Information on whether the numbers are actual or estimates, or whether there has not been any "
        "impact",
        "figures",
        choices=tuple(choice for group in FIGURES.values() for choice in group),
        help="About fields 3.4 to 3.11.",
    ),
    FormField(
        "3.13",
        "Reputational impact",
        "choices",
        _REPUTATION,
        choices=(
            "the major ICT-related incident has been reflected in the media",
            "the major ICT-related incident has resulted in repetitive complaints from different clients or "
            "financial counterparts on client-facing services or critical business relationships",
            "the financial entity will not be able to or is likely not to be able to meet regulatory "
            "requirements as a result of the major ICT-related incident",
            "the financial entity will or is likely to lose clients or financial counterparts with a "
            "material impact on its business as a result of the major ICT-related incident",
        ),
    ),
    FormField(
        "3.14",
        "Contextual information about the reputational impact",
        "text",
        _REPUTATION,
        help="Which media and how far they reach, the number of complaints, which rules could not be met, "
        "and whether you informed the media yourselves.",
    ),
    FormField("3.15", "Duration of the major ICT-related incident", "given"),
    FormField("3.16", "Service downtime", "given", "there was service downtime"),
    FormField(
        "3.17",
        "Information on whether the numbers for duration and service downtime are actual or estimates",
        "choice",
        choices=(
            "Actual figures",
            "Estimates",
            "Actual figures and estimates",
            "No information available",
        ),
    ),
    FormField(
        "3.18",
        "Types of impact in the Member States",
        "choices",
        _GEOGRAPHY,
        choices=(
            "clients",
            "financial counterparts",
            "branch of the financial entity",
            "financial entities within the group carrying out activities in the respective Member State",
            "financial market infrastructure",
            "third-party providers that may be common to other financial entities",
        ),
        help="What the incident affected in the other countries.",
    ),
    FormField(
        "3.19",
        "Description of how the major ICT-related incident has an impact in other Member States",
        "text",
        _GEOGRAPHY,
        help="For each country, what is affected and how badly.",
    ),
    FormField(
        "3.20",
        "Materiality thresholds for the classification criterion 'Data losses'",
        "choices",
        _DATA,
        choices=("availability", "authenticity", "integrity", "confidentiality"),
        help="What the data lost or could have lost.",
    ),
    FormField(
        "3.21",
        "Description of the data losses",
        "text",
        _DATA,
        help="Whose data it is (clients', others' or your own), what kind, whether it is confidential, and "
        "what someone could do with it.",
    ),
    FormField(
        "3.22",
        "Classification criterion 'Critical services affected'",
        "text",
        help="Which supervised services or critical functions are affected and which systems support them. "
        "If someone got in, how.",
    ),
    FormField(
        "3.23",
        "Type of the major ICT-related incident",
        "choices",
        choices=(CYBER, "Process failure", "System failure", "External event", "Payment-related", OTHER),
    ),
    FormField("3.24", "Other types of incidents", "line", "3.23 includes 'Other'"),
    FormField(
        "3.25",
        "Threats and techniques used by the threat actor",
        "choices",
        f"3.23 includes '{CYBER}'",
        choices=(
            "Social engineering (including phishing)",
            "(D)DoS",
            "Identity theft",
            "Data encryption for impact, including ransomware",
            "Resource hijacking",
            "Data exfiltration and manipulation, excluding identity theft",
            "Data destruction",
            "Defacement",
            "Supply-chain attack",
            OTHER,
        ),
    ),
    FormField("3.26", "Other types of techniques", "line", "3.25 includes 'Other'"),
    FormField(
        "3.27",
        "Information about affected functional areas and business processes",
        "text",
        help="Areas such as customer service, risk management, finance and accounting, or information "
        "technology. Processes such as payment initiation, card payments, credit transfers, "
        "authentication/authorization, settlement or customer onboarding.",
    ),
    FormField(
        "3.28",
        "Affected infrastructure components supporting business processes",
        "choice",
        choices=(YES, NO, NOT_AVAILABLE),
        help="Servers, operating systems, software, middleware, network components and the like.",
    ),
    FormField(
        "3.29",
        "Information about affected infrastructure components supporting business processes",
        "text",
        "3.28 is 'Yes'",
        help="Name them. Where you can, add the version, who runs them (you or which supplier), whether "
        "several functions share them, and what backup or recovery there is.",
    ),
    FormField(
        "3.30", "Impact on the financial interest of clients", "given", choices=(YES, NO, NOT_AVAILABLE)
    ),
    FormField(
        "3.31",
        "Reporting to other authorities",
        "choices",
        choices=(
            "Police/Law Enforcement",
            "CSIRT",
            "Data Protection Authority",
            "National Cybersecurity Agency",
            "None",
            OTHER,
        ),
        help="Everyone else who was told about the incident.",
    ),
    FormField("3.32", "Specification of 'other' authorities", "line", "3.31 includes 'Other'"),
    FormField(
        "3.33",
        "Temporary actions/measures taken or planned to be taken to recover from the incident",
        "yesno",
    ),
    FormField(
        "3.34",
        "Description of any temporary actions and measures taken or planned to be taken to recover from the "
        "incident",
        "text",
        "3.33 is 'Yes'",
        help="What was done, or is planned and by when, and when normal running is expected again. If "
        "nothing was done, say why.",
    ),
    FormField(
        "3.35",
        "Indicators of compromise",
        "text",
        f"3.23 includes '{CYBER}'",
        help="IP addresses, URLs, domains, file hashes, malware names, sender addresses and the like, so "
        "that others can look for the same attack.",
    ),
    FormField(
        "4.1",
        "High-level classification of root causes of the incident",
        "given",
        choices=(
            "malicious actions",
            "process failure",
            "system failure / malfunction",
            "human error",
            "external event",
        ),
    ),
    FormField(
        "4.2",
        "Detailed classification of root causes of the incident",
        "choices",
        choices=ROOT_CAUSES,
        help="Field 4.1 follows from this one.",
    ),
    FormField(
        "4.3",
        "Additional classification of root causes of the incident",
        "choices",
        "4.2 names a failure of monitoring, risk management, ICT operations, or systems acquisition and "
        "development",
        choices=tuple(choice for choices in ROOT_CAUSE_DETAILS.values() for choice in choices),
    ),
    FormField("4.4", "Other types of root cause types", "line", "4.2 includes an 'other'"),
    FormField(
        "4.5",
        "Information about the root causes of the incident",
        "text",
        help="What led to it, step by step, and why. For an attack: how they got in, what they did and how "
        "you found out. For repeat incidents: what they have in common.",
    ),
    FormField(
        "4.6",
        "Incident resolution summary",
        "text",
        help="What was done to end it for good and by whom, which procedures and controls changed or will "
        "and by when, how that answers the root cause, and the lessons learnt.",
    ),
    FormField("4.7", "Date and time when the incident root cause was addressed", "time"),
    FormField("4.8", "Date and time when the incident was resolved", "time"),
    FormField(
        "4.9",
        "Information if the permanent resolution date of the incident differs from the initially planned "
        "implementation date",
        "text",
        "it was resolved on another date than planned",
        help="Why.",
    ),
    FormField(
        "4.10",
        "Assessment of risk to critical functions for resolution purposes",
        "text",
        "it puts critical functions at risk in the sense of Directive 2014/59/EU, Article 2(1)(35)",
        help="For banks and investment firms with a resolution plan. Leave it empty if it does not apply.",
    ),
    FormField(
        "4.11",
        "Information relevant for resolution authorities",
        "text",
        "it affected the resolvability of the entity or the group",
        help="Its effect on solvency, liquidity, capital and running on, with figures. Leave it empty if it "
        "does not apply.",
    ),
    FormField(
        "4.12",
        "Materiality threshold for the classification criterion 'Economic impact'",
        "text",
        help="Which costs and losses count towards the threshold of EUR 100,000.",
    ),
    FormField("4.13", "Amount of gross direct and indirect costs and losses", "given"),
    FormField(
        "4.14",
        "Amount of financial recoveries",
        "amount",
        help="In euros: what insurance or others paid back, whenever. 0 if nothing.",
    ),
    FormField(
        "4.15",
        "Information on whether the non-major incidents have been recurring",
        "given",
        "several smaller incidents count together as this one",
    ),
    FormField(
        "4.16",
        "Date and time of occurrence of recurring incidents",
        "time",
        "several smaller incidents count together as this one",
        help="When the first of them began.",
    ),
)
BY_NUMBER = {f.number: f for f in FIELDS}


def choice_groups(field: FormField) -> list[tuple[str, list[tuple[str, str]]]]:
    """A field's choices as a page shows them: (heading, [(answer, label)])."""
    if field.number == "4.2":
        groups: dict[str, list[tuple[str, str]]] = {}
        for choice in field.choices:
            kind, _, label = choice.partition(": ")
            groups.setdefault(kind, []).append((choice, label))
        return list(groups.items())
    if field.number == "4.3":
        return [(cause, [(c, c) for c in choices]) for cause, choices in ROOT_CAUSE_DETAILS.items()]
    if field.kind == "figures":
        return [(group, [(c, c) for c in choices]) for group, choices in FIGURES.items()]
    if field.kind == "countries":
        return [("", list(COUNTRIES.items()))]
    return [("", [(c, c) for c in field.choices])]


ASKED = tuple(f for f in FIELDS if f.kind != "given")


# --- what a person typed -------------------------------------------------------------


class AnswerError(ValueError):
    """An answer that cannot go on the form; the message names the field."""


_MAX_LENGTH = {"line": 500, "text": 5000}
_MAX_NUMBER = 10**15
_TIME = TypeAdapter(Time)


def clean(number: str, value: Any, *, home: str = "") -> Any:
    """The answer to one field as Corvin stores it, or None for no answer.
    `home` is the entity's own country, which field 2.6 leaves out."""
    field = BY_NUMBER.get(number)
    if field is None or field.kind == "given":
        raise AnswerError(f"{number[:20]} is not a field to fill in on the DORA form")
    if value is None or value == "" or value == []:
        return None
    try:
        return _CLEAN[field.kind](field, value, home)
    except AnswerError as exc:
        raise AnswerError(f"Field {field.number}: {exc}") from None


def _text(field: FormField, value: Any, _home: str) -> str | None:
    if not isinstance(value, str):
        raise AnswerError("write it as text")
    text = readable(value).strip()
    limit = _MAX_LENGTH[field.kind]
    if len(text) > limit:
        raise AnswerError(f"at most {limit} characters")
    return (text if field.kind == "text" else " ".join(text.split())) or None


def _number(field: FormField, value: Any, _home: str) -> int | float:
    try:
        number = Decimal(str(value).strip()) if not isinstance(value, bool) else None
    except ArithmeticError:
        number = None
    if number is None or not number.is_finite() or not 0 <= number <= _MAX_NUMBER:
        raise AnswerError("give a number, 0 or more")
    if number == number.to_integral_value():
        return int(number)
    if field.kind == "count":
        raise AnswerError("give a whole number")
    return float(number.quantize(Decimal("0.01"), ROUND_HALF_UP))


def _time(_field: FormField, value: Any, _home: str) -> str:
    try:
        moment = _TIME.validate_python(value).astimezone(UTC)
    except (ValidationError, OverflowError):
        raise AnswerError("give a date and time") from None
    if moment > datetime.now(UTC) + CLOCK_SKEW:
        raise AnswerError("the time is in the future")
    return moment.isoformat(timespec="seconds")


def _yesno(_field: FormField, value: Any, _home: str) -> bool:
    if value in (True, "yes"):
        return True
    if value in (False, "no"):
        return False
    raise AnswerError("answer yes or no")


def _choice(field: FormField, value: Any, _home: str) -> str:
    if value not in field.choices:
        raise AnswerError(f"choose one of: {'; '.join(field.choices)}")
    return str(value)


def _choices(field: FormField, value: Any, _home: str) -> list[str]:
    chosen = [value] if isinstance(value, str) else value
    if not isinstance(chosen, list) or any(c not in field.choices for c in chosen):
        raise AnswerError(f"choose from: {'; '.join(field.choices)}")
    if "None" in chosen and len(set(chosen)) > 1:
        raise AnswerError("'None' goes with no other answer")
    return [c for c in field.choices if c in chosen]


def _figures(field: FormField, value: Any, home: str) -> list[str]:
    chosen = _choices(field, value, home)
    for group, options in FIGURES.items():
        if sum(c in options for c in chosen) > 1:
            raise AnswerError(f"give one answer for {group}")
    return chosen


def _countries(_field: FormField, value: Any, home: str) -> list[str]:
    chosen = [value] if isinstance(value, str) else value
    if not isinstance(chosen, list) or any(not isinstance(c, str) or c not in COUNTRIES for c in chosen):
        raise AnswerError("choose from the EEA countries, by their two-letter code")
    if home in chosen:
        raise AnswerError(f"leave out {COUNTRIES[home]}: the form asks for the other countries")
    return [c for c in COUNTRIES if c in chosen]


_CLEAN = {
    "line": _text,
    "text": _text,
    "count": _number,
    "amount": _number,
    "time": _time,
    "yesno": _yesno,
    "choice": _choice,
    "choices": _choices,
    "figures": _figures,
    "countries": _countries,
}


# --- as the form writes it -----------------------------------------------------------


def time_text(moment: datetime | None) -> str | None:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S") if moment else None


def percentage_text(value: float | None) -> str | None:
    """At most one decimal, rounded half up."""
    return _plain(Decimal(str(value)).quantize(Decimal("0.1"), ROUND_HALF_UP)) if value is not None else None


def amount_text(euros: float | None) -> str | None:
    """In thousands, with every decimal kept: 2 500 382 euros is 2500.382."""
    if euros is None:
        return None
    return f"{_plain(Decimal(str(euros)) / 1000)} (thousands of {CURRENCY})"


def _plain(number: Decimal) -> str:
    text = format(number, "f")
    return text.rstrip("0").rstrip(".") if "." in text else text


def duration_text(minutes: float | None) -> str | None:
    """DD:HH:MM."""
    if minutes is None:
        return None
    hours, rest = divmod(int(Decimal(str(minutes)).to_integral_value(ROUND_HALF_UP)), 60)
    return f"{hours // 24:02}:{hours % 24:02}:{rest:02}"


def answer_text(field: FormField, value: Any) -> str | None:
    """A stored answer as it goes on the form. None for one that is not
    complete: all three parts of field 3.12 are needed."""
    if value is None or value == []:
        return None
    if field.kind == "figures" and len(value) < len(FIGURES):
        return None
    if field.kind == "time":
        return time_text(datetime.fromisoformat(value))
    if field.kind == "amount":
        return amount_text(value)
    if isinstance(value, bool):
        return YES if value else NO
    return "; ".join(value) if isinstance(value, list) else str(value)


def high_level_causes(detailed: list[str]) -> list[str]:
    """Field 4.1 from the answer to 4.2."""
    kinds = [cause.partition(":")[0] for cause in detailed]
    return list(dict.fromkeys(_HIGH_LEVEL.get(kind, kind) for kind in kinds))


# --- a report ------------------------------------------------------------------------


@dataclass(frozen=True)
class Entry:
    """One field with what Corvin knows about it."""

    field: FormField
    text: str | None  # as the form writes it; None when there is nothing yet
    # Whether the field must be filled in, once a report reaches its section.
    # None when only a person can tell: `why` says what it depends on.
    needed: bool | None
    why: str = ""
    source: str = ""  # of a given field: "Settings", "Facts" or "Corvin"
    ask: str = ""  # what to write, where the field's name does not say it

    @property
    def missing(self) -> bool:
        return self.text is None and self.needed is True


def for_report(entries: Mapping[str, Entry], stage: str) -> list[Entry]:
    """The entries that belong in the report `stage`, in the form's order."""
    if stage in REPORTS:
        sections = REPORTS[stage][1]
        return [entries[f.number] for f in FIELDS if f.section in sections]
    return [entries[f.number] for f in FIELDS if f.section == 1 or f.number in WITHDRAWAL_FIELDS]


def lines(entries: list[Entry]) -> str:
    """The form as text (app/drafting/export.py reads it), under the official
    headings. A field that is needed and empty is a gap to fill in; one that
    is empty for a reason is named at the end, so the reader can check it."""
    out: list[str] = []
    blank: list[str] = []
    unneeded: list[str] = []
    heading = 0
    for entry in entries:
        field = entry.field
        if entry.text is None and not entry.missing:
            if entry.needed is None:
                blank.append(f"- {field.title}: {entry.why}")
            else:
                unneeded.append(field.number)
            continue
        if field.section != heading:
            heading = field.section
            out += [*([""] if out else []), f"## {SECTIONS[heading]}"]
        if entry.text is None:
            gap = f"{field.title}: {entry.ask}" if entry.ask else field.title
            out.append(f"- **{field.title}:** [PLACEHOLDER: {gap}]")
        elif "\n" in entry.text:
            out += [f"- **{field.title}:**", entry.text]
        else:
            out.append(f"- **{field.title}:** {entry.text}")
    if blank or unneeded:
        out += ["", "## Fields left empty", *blank]
    if unneeded:
        out.append(f"- Not needed for this incident: {', '.join(unneeded)}")
    return "\n".join(out)


def blank_lines(stage: str, known: Mapping[str, str]) -> str:
    """The form to fill in by hand, with what is `known` in advance. A later
    report has its own section and the fields that say what it is about."""
    sections = REPORTS[stage][1] if stage == "dora_initial" else REPORTS[stage][1][-1:]
    fields = [f for f in FIELDS if f.section in sections or f.number in SAME_IN_EVERY_REPORT]
    out: list[str] = []
    for section in dict.fromkeys(f.section for f in fields):
        out += [*([""] if out else []), f"## {SECTIONS[section]}"]
        for field in fields:
            if field.section != section:
                continue
            condition = f" (only if {field.only_if})" if field.only_if else ""
            value = known.get(field.number)
            if value:
                out.append(f"- **{field.title}:** {value}")
                continue
            label = f"- **{field.title}{condition}:**"
            if field.kind == "text":  # room for more than a line
                out += [label, f"[PLACEHOLDER: {field.help.rstrip('.') or 'fill in'}]"]
                continue
            out.append(f"{label} [PLACEHOLDER: {_how(field)}]")
            if field.choices:
                out.append(f"Choose from: {'; '.join(field.choices)}.")
    return "\n".join(out)


def _how(field: FormField) -> str:
    """What to write in a gap, in a word or two."""
    numbers = {
        "3.3": "UTC date and time",
        "2.2": "UTC date and time",
        "2.3": "UTC date and time",
        "3.4": "number",
        "3.5": "percent",
        "3.7": "percent",
        "3.10": "percent",
        "3.15": "days:hours:minutes",
        "3.16": "days:hours:minutes",
        "4.13": f"thousands of {CURRENCY}",
        "3.8": "yes or no",
    }
    kinds = {
        "time": "UTC date and time",
        "count": "number",
        "amount": f"thousands of {CURRENCY}",
        "yesno": "yes or no",
        "countries": "two-letter country codes",
    }
    return numbers.get(field.number) or kinds.get(field.kind) or ("choose" if field.choices else "fill in")


# --- the entity's own details (Settings) ---------------------------------------------


_LEI = re.compile(r"[A-Z0-9]{18}[0-9]{2}")


def is_lei(code: str) -> bool:
    """20 characters with the check digits of ISO 17442 (ISO 7064 MOD 97-10)."""
    if not _LEI.fullmatch(code):
        return False
    return int("".join(str(int(c, 36)) for c in code)) % 97 == 1
