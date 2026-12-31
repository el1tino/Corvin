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
from app.plain_text import readable

from .base import CLOCK_SKEW, Time

CLIENTS_AFFECTED = "clients_financial_interests_affected"
RECOVERED_AT = "regular_activities_recovered_at"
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

    @field_validator(RECOVERED_AT, mode="before")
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
    FactField("severe_operational_disruption", "Severe operational disruption", "yesno", "NIS2"),
    FactField("significant_financial_loss", "Significant financial loss", "yesno", "NIS2"),
    FactField(
        "affects_other_persons_considerable_damage", "Considerable damage to other persons", "yesno", "NIS2"
    ),
    FactField("personal_data_involved", "Personal data involved", "yesno", "GDPR"),
    FactField("data_subjects_affected_count", "Data subjects affected (count)", "number", "GDPR"),
    FactField("breach_likely_risk_to_individuals", "Likely risk to individuals (Art. 33)", "yesno", "GDPR"),
    FactField(
        "breach_likely_high_risk_to_individuals", "Likely high risk to individuals (Art. 34)", "yesno", "GDPR"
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
)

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
