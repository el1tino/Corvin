"""What the UK rules ask of one firm. The firm types are in app/laws.py.

Everyone weighs the FCA's three thresholds (SUP 15.18.6R(1)). The PRA adds
two, each for the firms it names (Regulatory Reporting 25.2(1)(a) and (c)).
Only a payment service provider has the 4-hour limit, so only it is asked
whether payment services are affected (SUP 15.14.18DD).

"Safety and soundness" is a threshold of both, but the FCA's covers other
market participants too and the PRA's the firm alone (Regulatory Reporting
25.2(1)(b)). Where that is the one reason to tell the PRA, a firm under both
is asked whether it is at risk itself.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .. import laws
from ..rules_engine.models import RuleSet
from ..schemas.facts import OWN_SOUNDNESS

# The thresholds that only the PRA has.
_PRA_ONLY = ("uk_stability_risk", "uk_policyholder_risk")


def not_asked(profile: Mapping[str, Any], facts: Mapping[str, Any] | None = None) -> frozenset[str]:
    """The facts about UK law that make no difference for this firm, or for
    its incident with these `facts`."""
    firm = laws.UK_FIRMS.get(profile.get("entity_type") or "")
    facts, pra = facts or {}, firm is not None and firm.pra
    asked = {
        "uk_stability_risk": pra and bool(profile.get("uk_financial_stability")),
        "uk_policyholder_risk": profile.get("entity_type") == "uk_insurer",
        "uk_payments_affected": laws.provides_payment_services(profile),
    }
    pra_told = any(asked[name] and facts.get(name) is True for name in _PRA_ONLY)
    asked[OWN_SOUNDNESS] = pra and facts.get("uk_safety_soundness") is True and not pra_told
    return frozenset(name for name, yes in asked.items() if not yes)


def tailored(ruleset: RuleSet, profile: Mapping[str, Any]) -> RuleSet:
    """The rules without the thresholds that do not bind this firm. An answer
    to one of those, sent with an alert, then decides nothing."""
    skipped = not_asked(profile)
    return ruleset.without({rule.id for rule in ruleset.rules if rule.missing_fields({}) <= skipped})
