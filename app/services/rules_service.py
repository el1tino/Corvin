"""Which version of the classification rules governs an incident.

The organisation's own clock decides: the version in force when it became
aware of the incident or, where the country's NIS2 law counts from
detection, when it detected it. Not when someone happens to run the rules,
so an older incident keeps its rules however late it is classified. The
time limits follow the same moment (app/clocks/start_dates.py). A law with
a transition rule of its own would need that rule written into its version;
none of today's has one.
"""

from __future__ import annotations

from datetime import UTC, datetime

from ..clocks import nis2
from ..clocks.start_dates import in_force, legal_day
from ..models import ClassificationRun, Incident
from ..rules_engine import load_ruleset_versions
from ..rules_engine.models import RuleSet

# Every version, those that have not started yet included.
RULESETS: dict[str, tuple[RuleSet, ...]] = load_ruleset_versions()


def _decided_at(framework: str, incident: Incident, member_state: str) -> datetime:
    if framework == "nis2":
        moment = nis2.decided_at(member_state, incident.awareness_at, incident.detected_at)
    else:
        moment = incident.awareness_at or incident.detected_at
    return moment or incident.created_at or datetime.now(UTC)


def ruleset_for(framework: str, incident: Incident, member_state: str | None) -> RuleSet:
    country = member_state or ""
    return in_force(RULESETS[framework], legal_day(_decided_at(framework, incident, country), country))


def rulesets_for(incident: Incident, member_state: str | None) -> dict[str, RuleSet]:
    return {framework: ruleset_for(framework, incident, member_state) for framework in RULESETS}


def other_rules_govern(incident: Incident, run: ClassificationRun, member_state: str | None) -> bool:
    """True when the run used rules with another start date than those that
    govern the incident now, because its time was changed since. A run under
    a version that was only corrected later still stands."""
    for framework, number in run.ruleset_versions.items():
        used = [r for r in RULESETS.get(framework, ()) if r.version == number]
        if used and used[0].applies_from != ruleset_for(framework, incident, member_state).applies_from:
            return True
    return False
