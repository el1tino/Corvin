"""What the UK rules ask of one firm. The firm types are in app/laws.py.

Everyone weighs the FCA's three thresholds (SUP 15.18.6R(1)). The PRA adds
two, each for the firms it names (Regulatory Reporting 25.2(1)(a) and (c)).
Only a payment service provider has the 4-hour limit, so only it is asked
whether payment services are affected (SUP 15.14.18DD).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .. import laws
from ..rules_engine.models import RuleSet


def not_asked(profile: Mapping[str, Any]) -> frozenset[str]:
    """The facts about UK law that make no difference for this firm."""
    firm = laws.UK_FIRMS.get(profile.get("entity_type") or "")
    asked = {
        "uk_stability_risk": firm is not None and firm.pra and bool(profile.get("uk_financial_stability")),
        "uk_policyholder_risk": profile.get("entity_type") == "uk_insurer",
        "uk_payments_affected": laws.provides_payment_services(profile),
    }
    return frozenset(name for name, yes in asked.items() if not yes)


def tailored(ruleset: RuleSet, profile: Mapping[str, Any]) -> RuleSet:
    """The rules without the thresholds that do not bind this firm. An answer
    to one of those, sent with an alert, then decides nothing."""
    skipped = not_asked(profile)
    return ruleset.without({rule.id for rule in ruleset.rules if rule.missing_fields({}) <= skipped})
