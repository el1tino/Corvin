"""The laws Corvin knows, what they are called, and which firms the UK's reach.

An entity is under EU law or under UK law, never both: one deployment is one
legal entity (docs/decisions.md). Its entity type decides. The UK types below
bring the UK's rules for operational incidents, which start on 18 March 2027
(FCA Handbook SUP 15.18, PRA Rulebook Regulatory Reporting 25), and the UK
GDPR. Every other type keeps DORA, NIS2 and the GDPR.

Profiles here are the regulatory profiles of app/services/profile_service.py.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

UK = "GB"
UK_INCIDENT = "uk_incident"
EU_LAWS = ("dora", "nis2", "gdpr")

# The UK choice stays hidden until the questions, the deadlines and the report
# form are all in (docs/plans/uk-incident-reporting-steps.md).
UK_OPEN = False

_NAMES = {UK_INCIDENT: "FCA/PRA"}


def law_name(regime: str) -> str:
    """What a law is called on pages, in reminders and in the audit trail."""
    return _NAMES.get(regime, regime.upper())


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


def is_uk(entity_type: str | None) -> bool:
    return entity_type in UK_FIRMS


def uk_laws(entity_type: str) -> list[str]:
    """What applies to a UK firm. It follows from its type: an admin does not
    choose."""
    return [UK_INCIDENT, "gdpr"] if UK_FIRMS[entity_type].report else ["gdpr"]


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


def mismatch(entity_type: str | None, member_state: str | None) -> str | None:
    """Why the country and the entity type do not fit together, if they don't."""
    if is_uk(entity_type):
        return None if member_state == UK else "A UK firm type needs GB as the country"
    if member_state == UK and UK_OPEN:
        return "For the United Kingdom, also choose a UK firm type: EU law does not apply there"
    return None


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
