"""The laws Corvin knows, what they are called, and which firms they reach.

An entity is under the law of one country or under EU law, never both: one
deployment is one legal entity (docs/decisions.md). Its entity type decides.
Each country in COUNTRIES has firm types of its own, which bring its laws.
Every other type keeps DORA, NIS2 and the GDPR.

The UK's are its rules for operational incidents, which start on 18 March
2027 (FCA Handbook SUP 15.18, PRA Rulebook Regulatory Reporting 25), and the
UK GDPR. Singapore's are the notices of its financial regulator, the Monetary
Authority of Singapore (MAS), and the Personal Data Protection Act (PDPA).

Profiles here are the regulatory profiles of app/services/profile_service.py.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

UK_INCIDENT = "uk_incident"
MAS_INCIDENT = "mas_incident"
PDPA = "pdpa"
EU_LAWS = ("dora", "nis2", "gdpr")
# Their deadlines do without an awareness time: they count from detecting or
# discovering the incident, or from a decision.
WITHOUT_AWARENESS = (UK_INCIDENT, MAS_INCIDENT, PDPA)

_NAMES = {UK_INCIDENT: "FCA/PRA", MAS_INCIDENT: "MAS"}


def law_name(regime: str) -> str:
    """What a law is called on pages, in reminders and in the audit trail."""
    return _NAMES.get(regime, regime.upper())


class Firm(Protocol):
    """One kind of firm an admin can choose, of a country with its own laws."""

    @property
    def label(self) -> str: ...

    @property
    def laws(self) -> list[str]:
        """What applies to it. An admin does not choose."""
        ...


@dataclass(frozen=True)
class Country:
    """A country whose own laws Corvin knows, and not through the EU."""

    code: str  # ISO 3166-1, as in the settings
    # What the names of its firm types, settings and styles begin with.
    key: str
    name: str
    in_words: str  # its name in a sentence
    adjective: str
    firms: Mapping[str, Firm]
    # What a profile says of its firms only, each yes or no.
    profile_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class UkFirm:
    """One kind of UK firm an admin can choose."""

    label: str
    # Who sends the detailed report, which is updated and finished later: the
    # firms of SUP 15.18.3R and PRA Regulatory Reporting 25.1. Every other
    # FCA-authorised firm sends a short one, once (SUP 15.18.1R).
    report: str | None
    pra: bool = False
    payment_services: bool = False

    @property
    def laws(self) -> list[str]:
        return [UK_INCIDENT, "gdpr"] if self.report else ["gdpr"]


UK_FIRMS: dict[str, UkFirm] = {
    "uk_bank": UkFirm("UK bank, building society or PRA-designated investment firm", "detailed", pra=True),
    "uk_insurer": UkFirm("UK insurer under Solvency II", "detailed", pra=True),
    "uk_payment_firm": UkFirm("UK payment or e-money institution", "detailed", payment_services=True),
    "uk_enhanced_firm": UkFirm(
        "UK enhanced scope SMCR firm, CASS large firm, investment exchange, trade repository or "
        "credit rating agency",
        "detailed",
    ),
    "uk_fca_firm": UkFirm("Other UK firm authorised by the FCA", "short"),
    "uk_other": UkFirm("UK organisation not authorised by the FCA or the PRA", None),
}


@dataclass(frozen=True)
class SgFirm:
    """One kind of Singapore firm an admin can choose."""

    label: str
    # MAS has one notice for each of twelve kinds of firm. A kind is listed
    # once its own notice has been read.
    notice: str | None

    @property
    def laws(self) -> list[str]:
        return [MAS_INCIDENT, PDPA] if self.notice else [PDPA]


SG_FIRMS: dict[str, SgFirm] = {
    "sg_bank": SgFirm("Bank in Singapore", "FSM-N05"),
    "sg_insurer": SgFirm(
        "Insurer licensed in Singapore, other than a captive or marine mutual insurer", "FSM-N03"
    ),
    # MAS's FAQ says "all licensees" for this one. The notice itself covers
    # only these, so any other firm with a payment licence is left out.
    "sg_payment_firm": SgFirm(
        "Designated payment system operator or settlement institution, or digital payment token service "
        "provider, in Singapore",
        "FSM-N13",
    ),
    # The notice also covers exchanges, clearing houses, trade repositories
    # and benchmark firms. For some of their incidents it points to other
    # regulations (paragraph 7), which have not been read.
    "sg_capital_markets_firm": SgFirm(
        "Capital markets services licence holder, or approved trustee of a collective investment scheme, "
        "in Singapore",
        "FSM-N21",
    ),
    "sg_other": SgFirm("Organisation in Singapore not regulated by MAS", None),
}

UNITED_KINGDOM = Country(
    code="GB",
    key="uk",
    name="United Kingdom",
    in_words="the United Kingdom",
    adjective="UK",
    firms=UK_FIRMS,
    profile_fields=("uk_payment_services", "uk_financial_stability"),
)
SINGAPORE = Country(
    code="SG",
    key="sg",
    name="Singapore",
    in_words="Singapore",
    adjective="Singapore",
    firms=SG_FIRMS,
)
COUNTRIES = (UNITED_KINGDOM, SINGAPORE)
# Of every country: a profile has those of its own.
PROFILE_FIELDS = tuple(field for country in COUNTRIES for field in country.profile_fields)


def country_of(entity_type: str | None) -> Country | None:
    """The country a firm type belongs to. None for one under EU law."""
    return next((country for country in COUNTRIES if entity_type in country.firms), None)


def firm(entity_type: str | None) -> Firm | None:
    country = country_of(entity_type)
    return country.firms[entity_type or ""] if country else None


def laws_of(entity_type: str | None) -> list[str] | None:
    """The laws that follow from a firm type. None where an admin chooses."""
    chosen = firm(entity_type)
    return chosen.laws if chosen else None


def asks_awareness(entity_type: str | None) -> bool:
    """Whether any law of this firm counts from when it became aware of an
    incident. Singapore's count from detecting it, or from a decision."""
    applying = laws_of(entity_type)
    return applying is None or any(law not in WITHOUT_AWARENESS for law in applying)


def mismatch(entity_type: str | None, member_state: str | None) -> str | None:
    """Why the country and the entity type do not fit together, if they don't."""
    if country := country_of(entity_type):
        fits = member_state == country.code
        return None if fits else f"A {country.adjective} firm type needs {country.code} as the country"
    for country in COUNTRIES:
        if member_state == country.code:
            return (
                f"For {country.in_words}, also choose a {country.adjective} firm type: "
                "EU law does not apply there"
            )
    return None


def mas_notice(profile: Mapping[str, Any]) -> str | None:
    """The MAS notice a firm is under, by its number."""
    firm = SG_FIRMS.get(profile.get("entity_type") or "")
    return firm.notice if firm else None


# --- the UK's rules for operational incidents --------------------------------------


def provides_payment_services(profile: Mapping[str, Any]) -> bool:
    firm = UK_FIRMS.get(profile.get("entity_type") or "")
    return firm is not None and (firm.payment_services or bool(profile.get("uk_payment_services")))


def report_kind(profile: Mapping[str, Any]) -> str | None:
    """ "detailed", "short" or None. Every payment service provider sends the
    detailed report, whatever else it is (SUP 15.18.3R)."""
    firm = UK_FIRMS.get(profile.get("entity_type") or "")
    if firm is None or firm.report is None:
        return None
    return "detailed" if provides_payment_services(profile) else firm.report


def regulators(entity_type: str | None) -> str:
    firm = UK_FIRMS.get(entity_type or "")
    if firm is None or firm.report is None:
        return ""
    return "the FCA and the PRA" if firm.pra else "the FCA"


def eased(before: Mapping[str, Any], after: Mapping[str, Any]) -> list[str]:
    """What a UK firm would no longer have to do if its profile changed from
    `before` to `after`, where UK incident reporting applies under both."""
    if not (report_kind(before) and report_kind(after)):
        return []
    found = []
    if report_kind(before) == "detailed" and report_kind(after) == "short":
        found.append("Updates and final reports would stop: the short report is sent once.")
    if UK_FIRMS[before["entity_type"]].pra and not UK_FIRMS[after["entity_type"]].pra:
        found.append("The PRA would no longer be told.")
    if provides_payment_services(before) and not provides_payment_services(after):
        found.append("The 4-hour limit for payment services would stop.")
    if before.get("uk_financial_stability") and not after.get("uk_financial_stability"):
        found.append("The question about the stability of the UK financial system would stop.")
    return found
