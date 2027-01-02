"""The canonical incident-facts schema.

This is the single source of truth for which fields the classification
rules engine (app/rules_engine/rules/*.yaml) can reference. Both the manual
intake form and the webhook endpoint validate against this model before the
data reaches the engine, so a typo'd field name fails loudly at intake
rather than silently reading as "missing" forever.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field, TypeAdapter, field_validator, model_validator

from app.audit.jcs import canonicalize
from app.laws import MAS_INCIDENT, PDPA, UK_INCIDENT, law_name
from app.plain_text import readable

from .base import CLOCK_SKEW, Time

CLIENTS_AFFECTED = "clients_financial_interests_affected"
RECOVERED_AT = "regular_activities_recovered_at"
RESOLVED_AT = "uk_resolved_at"
PAYMENTS_AFFECTED = "uk_payments_affected"
TRUST_SERVICES_AFFECTED = "nis2_trust_services_affected"
OWN_SOUNDNESS = "uk_own_soundness_at_risk"
MAS_OPERATIONS, MAS_CUSTOMERS = "mas_operations_impact", "mas_customer_impact"
PERSONAL_DATA = "personal_data_involved"
STAYED_INSIDE, LISTED_DATA = "pdpa_within_organisation", "pdpa_listed_data"
OTHER_HARM = "pdpa_other_harm"
# They decide no classification, but deadlines depend on them.
DEADLINE_FACTS = (RESOLVED_AT, PAYMENTS_AFFECTED, TRUST_SERVICES_AFFECTED)
_TIME = TypeAdapter(Time)


class IncidentFacts(BaseModel):
    # --- DORA (Delegated Regulation 2024/1772, Articles 6 and 9) ---
    # Article 6 gate: ICT services/systems supporting critical or important
    # functions, or financial services needing authorisation, registration or
    # supervision, were affected.
    critical_services_affected: bool | None = None
    # Article 9(5)(b): successful, malicious and unauthorised access to network
    # and information systems. Also meets the Article 6 gate on its own
    # (Article 6(c)). Access through an ICT third-party service provider
    # counts, and so does access where no data loss is known (ESA Q&A
    # 2026_7779, brief item M11). One fact for both, by the owner's decision
    # of 18 December 2026.
    malicious_unauthorised_access: bool | None = None
    # Article 9(1)
    affected_clients_pct: float | None = Field(default=None, ge=0, le=100)
    affected_clients_count: int | None = Field(default=None, ge=0)
    affected_financial_counterparts_pct: float | None = Field(default=None, ge=0, le=100)
    affected_transactions_count_pct: float | None = Field(default=None, ge=0, le=100)
    affected_transactions_value_pct: float | None = Field(default=None, ge=0, le=100)
    relevant_clients_or_counterparts_affected: bool | None = None
    # Article 9(2)
    reputational_impact: bool | None = None
    # Article 9(3)
    incident_duration_hours: float | None = Field(default=None, ge=0)
    downtime_minutes: int | None = Field(default=None, ge=0)
    # Downtime only counts when the services that were down support critical
    # or important functions (Article 9(3)(b)).
    downtime_affects_critical_functions: bool | None = None
    # Article 9(4)
    member_states_affected_count: int | None = Field(default=None, ge=0)
    # Article 9(5)(a): loss of availability, authenticity, integrity or
    # confidentiality of data. Not the same fact as `personal_data_involved`.
    data_loss_confidentiality: bool | None = None
    data_loss_integrity: bool | None = None
    data_loss_availability: bool | None = None
    data_loss_authenticity: bool | None = None
    # ...which only counts with an adverse impact on business objectives or on
    # meeting regulatory requirements.
    data_loss_adverse_impact: bool | None = None
    # Article 9(6)
    economic_impact_amount_eur: float | None = Field(default=None, ge=0)
    # Not criteria, but the intermediate report states both (Delegated
    # Regulation 2025/301 Article 3(c) and (i)), and each can mean that
    # someone must be told (services/duty_service.py). The time is kept as
    # ISO 8601 in UTC.
    regular_activities_recovered_at: str | None = None
    clients_financial_interests_affected: bool | None = None

    # --- NIS2 ---
    severe_operational_disruption: bool | None = None
    significant_financial_loss: bool | None = None
    affects_other_persons_considerable_damage: bool | None = None
    # Article 23(4), last subparagraph: asked of a trust service provider
    # (Settings), for the deadline alone.
    nis2_trust_services_affected: bool | None = None

    # --- UK incident reporting (FCA SUP 15.18.6R(1), PRA Regulatory Reporting
    # 1.2 and 25.2(1)) ---
    # An operational incident is one of these two...
    uk_service_disrupted: bool | None = None
    uk_data_affected: bool | None = None
    # ...and is reported when it poses one of these risks. The last two are
    # the PRA's own (services/uk_service.py says who is asked).
    uk_consumer_harm: bool | None = None
    uk_safety_soundness: bool | None = None
    # The PRA's threshold is about the firm alone. It decides who gets the
    # report (services/uk_service.py), not whether there is one.
    uk_own_soundness_at_risk: bool | None = None
    uk_market_risk: bool | None = None
    uk_stability_risk: bool | None = None
    uk_policyholder_risk: bool | None = None
    # Whether the 4 hours for payment services count (SUP 15.14.18DD).
    uk_payments_affected: bool | None = None
    # What the final report's time limit runs from (SUP 15.18.9R).
    uk_resolved_at: str | None = None

    # --- MAS (paragraph 2 of its notices: "relevant incident") ---
    # A system malfunction or an IT security incident...
    mas_system_or_security: bool | None = None
    # ...which has one of these effects.
    mas_operations_impact: bool | None = None
    mas_customer_impact: bool | None = None

    # --- PDPA (section 26B), which also reads the first two of the GDPR's ---
    # Subsection (4): such a breach is never a notifiable one.
    pdpa_within_organisation: bool | None = None
    # Significant harm (subsection (1)(a)): because regulation 3 and its
    # schedule say so, or for another reason.
    pdpa_listed_data: bool | None = None
    pdpa_other_harm: bool | None = None

    # --- GDPR ---
    personal_data_involved: bool | None = None
    data_subjects_affected_count: int | None = Field(default=None, ge=0)
    breach_likely_risk_to_individuals: bool | None = None
    breach_likely_high_risk_to_individuals: bool | None = None
    # Article 33(5): every breach is documented with "its effects and the
    # remedial action taken"; Article 33(3)(c) and (d) ask for the same two in
    # the notification. Text that decides nothing (TEXT_FACTS below).
    gdpr_likely_consequences: str | None = Field(default=None, max_length=5000)
    gdpr_measures_taken: str | None = Field(default=None, max_length=5000)
    # Article 33(3)(a), for the notification.
    gdpr_data_subject_categories: str | None = Field(default=None, max_length=5000)
    gdpr_data_record_categories: str | None = Field(default=None, max_length=5000)

    # Rule authors may add fields without a schema change. Infinity and NaN
    # are refused, like anything else the audit trail's canonical JSON
    # (RFC 8785, brief item M1) cannot record exactly.
    model_config = {"extra": "allow", "allow_inf_nan": False}

    @field_validator(
        "gdpr_likely_consequences",
        "gdpr_measures_taken",
        "gdpr_data_subject_categories",
        "gdpr_data_record_categories",
        mode="before",
    )
    @classmethod
    def _plain_text(cls, value: Any) -> Any:
        return (readable(value).strip() or None) if isinstance(value, str) else value

    @field_validator(RECOVERED_AT, RESOLVED_AT, mode="before")
    @classmethod
    def _utc_time(cls, value: Any) -> Any:
        if value is None or value == "":
            return None
        moment = _TIME.validate_python(value).astimezone(UTC)
        if moment > datetime.now(UTC) + CLOCK_SKEW:
            raise ValueError("is in the future")
        return moment.isoformat(timespec="seconds")

    @model_validator(mode="after")
    def _fits_the_audit_trail(self) -> IncidentFacts:
        try:
            canonicalize(self.model_dump())
        except (TypeError, ValueError) as exc:
            raise ValueError(f"the audit trail cannot record these facts exactly: {exc}") from None
        return self

    def to_engine_dict(self) -> dict:
        return self.model_dump(exclude_none=True)


@dataclass(frozen=True)
class FactField:
    """How one fact is asked for on the intake and edit forms."""

    name: str
    label: str
    kind: str  # "yesno" (Unknown / Yes / No), "number", "percent", "text" or "time"
    group: str
    step: str = "1"
    # False for a fact no rule reads: a change to it leaves every
    # classification as it was.
    decides: bool = True
    # What to know before answering, shown with the question.
    advice: str = ""
    # A longer list to look things up in, folded away under the question.
    look_up: str = ""
    listed: tuple[str, ...] = ()


_UK, _MAS, _PDPA = law_name(UK_INCIDENT), law_name(MAS_INCIDENT), law_name(PDPA)

# One list drives both forms, so every schema field is asked for and a
# yes/no question always offers "Unknown" (an unticked checkbox used to be
# read as "No", which hid missing answers from the engine).
FACT_FIELDS: tuple[FactField, ...] = (
    FactField(
        "critical_services_affected",
        "Critical services affected (ICT supporting critical or important functions, "
        "or supervised financial services)",
        "yesno",
        "DORA",
    ),
    FactField(
        "malicious_unauthorised_access",
        "Successful, malicious and unauthorised access to your systems, "
        "including through an ICT third-party service provider",
        "yesno",
        "DORA",
        # ESA Q&A 2026_7779 and 2025_7613.
        advice="Answer Yes even if no data loss is known. A customer fooled by phishing in "
        "their own email does not count, unless your services were affected.",
    ),
    FactField("affected_clients_pct", "Clients affected (%)", "percent", "DORA", "0.1"),
    FactField("affected_clients_count", "Clients affected (number)", "number", "DORA"),
    FactField(
        "affected_financial_counterparts_pct", "Financial counterparts affected (%)", "percent", "DORA", "0.1"
    ),
    FactField(
        "affected_transactions_count_pct",
        "Transactions affected, by number (% of daily average)",
        "percent",
        "DORA",
        "0.1",
    ),
    FactField(
        "affected_transactions_value_pct",
        "Transactions affected, by value (% of daily average)",
        "percent",
        "DORA",
        "0.1",
    ),
    FactField(
        "relevant_clients_or_counterparts_affected",
        "Relevant clients or financial counterparts affected",
        "yesno",
        "DORA",
    ),
    FactField(
        "reputational_impact",
        "Reputational impact (media attention, repeated complaints, regulatory breach, "
        "likely loss of clients)",
        "yesno",
        "DORA",
    ),
    FactField("incident_duration_hours", "Incident duration so far (hours)", "number", "DORA", "0.1"),
    FactField("downtime_minutes", "Service downtime (minutes)", "number", "DORA"),
    FactField(
        "downtime_affects_critical_functions",
        "Downtime was of services supporting critical or important functions",
        "yesno",
        "DORA",
    ),
    FactField("member_states_affected_count", "EU Member States affected (count)", "number", "DORA"),
    FactField("data_loss_confidentiality", "Data loss: confidentiality", "yesno", "DORA"),
    FactField("data_loss_integrity", "Data loss: integrity", "yesno", "DORA"),
    FactField("data_loss_availability", "Data loss: availability", "yesno", "DORA"),
    FactField("data_loss_authenticity", "Data loss: authenticity", "yesno", "DORA"),
    FactField(
        "data_loss_adverse_impact",
        "Data loss harms business objectives or regulatory compliance",
        "yesno",
        "DORA",
    ),
    FactField(
        "economic_impact_amount_eur",
        "Costs and losses, actual or likely (EUR)",
        "number",
        "DORA",
        "0.01",
        # ESA Q&A 2025_7439.
        advice="Include staff time clearly spent on the incident, even without paid overtime.",
    ),
    FactField(
        CLIENTS_AFFECTED,
        "Clients' financial interests affected (if so, they must be told)",
        "yesno",
        "DORA",
        decides=False,
    ),
    FactField(RECOVERED_AT, "Regular activities back to normal since", "time", "DORA", decides=False),
    FactField(
        "severe_operational_disruption",
        "Severe operational disruption",
        "yesno",
        "NIS2",
        # Implementing Regulation 2024/2690, Articles 3 and 5 to 14, in short.
        look_up="If you provide digital services, you have your own limits",
        listed=(
            "They are in Regulation 2024/2690, Articles 3 to 14. They are for providers of DNS, domain "
            "registries, cloud services, data centres, content delivery networks, managed IT or security "
            "services, online marketplaces, search engines, social networks and trust services.",
            "If one of your limits is met, the incident is significant: answer Yes. Example: a cloud service "
            "is completely down for more than 30 minutes (Article 7).",
            "Planned maintenance that goes to plan does not count (Article 3(2)). An outage that goes beyond "
            "the plan can.",
            "Corvin does not check these limits for you.",
        ),
    ),
    FactField("significant_financial_loss", "Significant financial loss", "yesno", "NIS2"),
    FactField(
        "affects_other_persons_considerable_damage", "Considerable damage to other persons", "yesno", "NIS2"
    ),
    FactField(
        TRUST_SERVICES_AFFECTED,
        "Your trust services are affected",
        "yesno",
        "NIS2",
        decides=False,
        advice="If so, or while this is unknown, the incident notification is due within 24 hours instead "
        "of 72.",
    ),
    # What to weigh, and the examples, are the regulators': FCA FG26/3 chapters
    # 3 and 4, PRA SS1/26 chapter 3.
    FactField(
        "uk_service_disrupted",
        "A service to someone outside the firm was disrupted",
        "yesno",
        _UK,
        advice="Customers, other firms, market participants and the rest of your group all count. "
        "A planned interruption that goes to plan does not.",
    ),
    FactField(
        "uk_data_affected",
        "Data of someone outside the firm lost its availability, authenticity, integrity or confidentiality",
        "yesno",
        _UK,
        advice="For example: it cannot be reached, it is wrong or incomplete, or the wrong people saw it.",
    ),
    FactField(
        "uk_consumer_harm",
        "Risk of intolerable harm to consumers, from which they cannot easily recover",
        "yesno",
        _UK,
        advice="Weigh how many people are affected, how vulnerable they are and how long it lasts. "
        "Example: a failed upgrade keeps a bank's customers out of its mobile app.",
    ),
    FactField(
        "uk_safety_soundness",
        "Risk to the safety and soundness of the firm, or of others in the market",
        "yesno",
        _UK,
        advice="Weigh your reputation, your legal duties and contracts, and whether you can still provide "
        "your services. Example: stolen customer data makes the news and clients begin to leave.",
    ),
    FactField(
        OWN_SOUNDNESS,
        "Your own firm's safety and soundness is at risk",
        "yesno",
        _UK,
        decides=False,
        advice="The PRA asks about your firm alone. Answer No if only others in the market are at risk: the "
        "report then goes to the FCA only, unless the PRA already has one.",
    ),
    FactField(
        "uk_market_risk",
        "Risk to market stability, market integrity or confidence in the UK financial system",
        "yesno",
        _UK,
        advice="Weigh the effect on counterparties and other market participants, and on the reputation of "
        "the financial sector.",
    ),
    FactField(
        "uk_stability_risk",
        "Risk to the stability of the UK financial system",
        "yesno",
        _UK,
        advice="Weigh knock-on effects on other firms. Example: a payment service fails, payments stall at "
        "several firms and they run short of cash.",
    ),
    FactField(
        "uk_policyholder_risk",
        "Risk to the protection of people who are or may become your policyholders",
        "yesno",
        _UK,
        advice="Example: a supplier loses critical data and you cannot pay insurance claims.",
    ),
    FactField(
        PAYMENTS_AFFECTED,
        "Your payment services are affected",
        "yesno",
        _UK,
        decides=False,
        advice="If so, or while this is unknown, the first report is due within 4 hours of detecting the "
        "incident.",
    ),
    FactField(
        RESOLVED_AT,
        "Resolved since",
        "time",
        _UK,
        decides=False,
        advice="Resolved means that the immediate impact has been dealt with, even if the cause is still "
        "being repaired.",
    ),
    # The examples are MAS's own: FAQ on the notices, A5 to A7, A9, A16, A17 and A19.
    FactField(
        "mas_system_or_security",
        "A critical system failed, or there was a security breach of one, or one that compromises "
        "customer information",
        "yesno",
        _MAS,
        advice="Critical systems are for example cash machines, online banking and payments. Hacking and "
        "denial of service attacks count, attempts that failed do not.",
    ),
    FactField(
        MAS_OPERATIONS,
        "Severe and widespread impact on the firm's operations",
        "yesno",
        _MAS,
        advice="The time of day makes no difference. Answer No if a backup took over and everything kept "
        "working.",
    ),
    FactField(
        MAS_CUSTOMERS,
        "Material effect on the firm's service to its customers",
        "yesno",
        _MAS,
        advice="One cash machine that is down is unlikely to count. An attack that keeps customers out "
        "does, even if no customer information was taken.",
    ),
    FactField(
        PERSONAL_DATA,
        "Personal data breach",
        "yesno",
        "GDPR",
        advice="Personal data was lost, destroyed, changed, out of reach, or seen or passed on without "
        "permission. It counts by accident too; planned maintenance does not.",
    ),
    FactField("data_subjects_affected_count", "Data subjects affected (count)", "number", "GDPR"),
    FactField(
        "breach_likely_risk_to_individuals",
        "Risk to the people affected (Art. 33)",
        "yesno",
        "GDPR",
        advice="Answer No only if a risk is unlikely.",
    ),
    FactField(
        "breach_likely_high_risk_to_individuals",
        "Likely high risk to the people affected (Art. 34)",
        "yesno",
        "GDPR",
        advice="If so, tell the authority, and the people affected too unless an exception applies.",
    ),
    FactField(
        "gdpr_data_subject_categories",
        "Whose data it is, such as clients or staff (Art. 33)",
        "text",
        "GDPR",
        decides=False,
    ),
    FactField(
        "gdpr_data_record_categories",
        "What data it is, and roughly how many records (Art. 33)",
        "text",
        "GDPR",
        decides=False,
    ),
    FactField(
        "gdpr_likely_consequences",
        "Effects of the personal data breach, actual or likely (Art. 33)",
        "text",
        "GDPR",
        decides=False,
    ),
    FactField(
        "gdpr_measures_taken",
        "What was done or is planned to put it right (Art. 33)",
        "text",
        "GDPR",
        decides=False,
    ),
    FactField(
        STAYED_INSIDE,
        "It stayed inside your organisation",
        "yesno",
        _PDPA,
        advice="For example, an email to the wrong department. Answer No if data or a device was lost or "
        "thrown away.",
    ),
    FactField(
        LISTED_DATA,
        "Data on the official list, together with a name or ID number, or what opens an account",
        "yesno",
        _PDPA,
        advice="One person is enough. Most of what a bank holds about its customers is on the list.",
        # Regulation 3 and the schedule of the Notification of Data Breaches
        # Regulations 2021, in short.
        look_up="What is on the official list",
        listed=(
            "On its own: an account name or number (a bank account number counts) together with a password, "
            "security code, security answer, fingerprint or other data that opens the account.",
            "All below count together with the person's full name, an alias they use, or an identity card, "
            "passport or other government ID number.",
            "Money: salary and other pay, income from sales, a credit, charge or debit card number, the "
            "number of an account with a bank or finance company, net worth, deposits, withdrawals, loans, "
            "payments received, creditworthiness, investments and debts.",
            "Life, accident and health insurance: the terms, premiums, benefits and claims.",
            "Health: sexually transmitted disease, HIV, schizophrenia or delusional disorder, addiction, "
            "fertility treatment, contraception, abortion, organ donation or transplant, suicide or an "
            "attempt.",
            "People at risk: domestic, child or sexual abuse, adoption, children and vulnerable adults in an "
            "investigation, in care or before a court, victims of sexual offences, and places of safety.",
            "A private key used for electronic signatures or records.",
            "Not data that was public already, other than through a breach, or that the law lets you "
            "disclose.",
        ),
    ),
    FactField(
        OTHER_HARM,
        "Significant harm to someone is likely for another reason",
        "yesno",
        _PDPA,
        advice="Severe physical, psychological, economic or financial harm, or what a reasonable person "
        "would call severe.",
    ),
)

# What the PDPA asks as well as the GDPR, in its own words. The answers are
# kept under one name: a firm is under one of the two laws, never both.
_ALSO_PDPA = (
    FactField(
        PERSONAL_DATA,
        "Personal data involved",
        "yesno",
        _PDPA,
        advice="Seen, taken, used, passed on, changed or disposed of without permission, or on a lost device "
        "that someone could open.",
    ),
    FactField(
        "data_subjects_affected_count",
        "People affected (number)",
        "number",
        _PDPA,
        advice="From 500 the PDPC must be told. An estimate is enough, so don't wait for the exact number.",
    ),
)
_ALSO_PDPA_TEXTS = (
    FactField("gdpr_data_record_categories", "What personal data it is", "text", _PDPA, decides=False),
    FactField(
        "gdpr_likely_consequences",
        "How it could harm the people affected",
        "text",
        _PDPA,
        decides=False,
    ),
    FactField(
        "gdpr_measures_taken",
        "What was done or is planned, against the harm and against what caused it",
        "text",
        _PDPA,
        decides=False,
    ),
)


def fields_of(group: str) -> tuple[FactField, ...]:
    """One law's questions, in the order a form asks them."""
    own = tuple(f for f in FACT_FIELDS if f.group == group)
    return (*_ALSO_PDPA, *own, *_ALSO_PDPA_TEXTS) if group == _PDPA else own


# Written for people and documents.
TEXT_FACTS = tuple(f.name for f in FACT_FIELDS if f.kind == "text")
TIME_FACTS = tuple(f.name for f in FACT_FIELDS if f.kind == "time")
_DECIDES_NOTHING = frozenset(f.name for f in FACT_FIELDS if not f.decides)


def deciding_facts(facts: dict[str, Any]) -> dict[str, Any]:
    """The facts a classification can depend on."""
    return {name: value for name, value in facts.items() if name not in _DECIDES_NOTHING}


def stored_time(value: Any) -> datetime | None:
    """A time fact as stored. None for anything else, such as what an older
    alert sent under the same name."""
    try:
        moment = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return moment.astimezone(UTC) if moment.tzinfo else None
