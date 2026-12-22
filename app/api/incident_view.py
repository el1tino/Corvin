"""How the incident page words what the services return: facts as on the
form, and the engine's explanations without their brackets."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..clocks.utils import to_local
from ..models import Incident
from ..schemas.facts import FACT_FIELDS, TEXT_FACTS, stored_time
from ..services import applicability_service, review_service
from ..services.next_step_service import fact_label

FACT_GROUPS = ("DORA", "NIS2", "GDPR")

# "[NOT MET] What the rule asks (dora.rule_id); missing: field, field"
_EXPLANATION = re.compile(
    r"\[(?P<state>MET|NOT MET|UNKNOWN)\] (?P<text>.*) \((?P<rule>[\w.]+)\)(?:; missing: (?P<missing>.*))?",
    re.DOTALL,
)


@dataclass(frozen=True)
class Explanation:
    text: str
    state: str = ""  # "met", "not met", "unknown", or "" for plain text
    rule: str = ""
    missing: list[str] = field(default_factory=list)


def explained(line: str) -> Explanation:
    """One line the rules engine recorded, taken apart for display. The
    recorded line itself never changes."""
    found = _EXPLANATION.fullmatch(line)
    if found is None:
        return Explanation(line)
    missing = (found["missing"] or "").split(", ") if found["missing"] not in (None, "", "n/a") else []
    return Explanation(
        found["text"], found["state"].lower(), found["rule"], [fact_label(name) for name in missing]
    )


def fact_value(value: Any, kind: str, tz: str) -> str:
    if kind == "time" and (moment := stored_time(value)):
        return to_local(moment, tz).strftime("%Y-%m-%d %H:%M %Z")
    text = review_service.value_text(value)
    if kind == "number" and text.replace(".", "", 1).isdecimal():
        whole, _, rest = text.partition(".")  # 150 000, as EU texts group digits
        return f"{int(whole):,}".replace(",", "\u00a0") + (f".{rest}" if rest else "")
    return f"{text}%" if kind == "percent" else text.capitalize() if kind == "yesno" else text


def fact_groups(facts: dict, tz: str) -> list[tuple[str, list[tuple[str, str, bool]]]]:
    """The known facts by regime, in form order, as (label, value, whether
    it is a text to read rather than a figure)."""
    groups = [
        (
            group,
            [
                (f.label, fact_value(facts[f.name], f.kind, tz), f.kind == "text")
                for f in FACT_FIELDS
                if f.group == group and facts.get(f.name) is not None
            ],
        )
        for group in FACT_GROUPS
    ]
    known = {f.name for f in FACT_FIELDS}
    # Recorded under a name this version no longer asks for: still shown.
    if other := [
        (fact_label(k), review_service.value_text(v), False) for k, v in facts.items() if k not in known
    ]:
        groups.append(("Other", other))
    return [(group, rows) for group, rows in groups if rows]


def folded_groups(profile: dict) -> tuple[str, ...]:
    """The regimes this organisation is not assessed under, whose facts the
    form folds away."""
    applies = applicability_service.assess(
        profile.get("entity_type"), profile.get("regimes") or (), profile.get("nis2_override_reason")
    ).applies
    return tuple(group for group in FACT_GROUPS if not applies(group.lower()))


def unknown_facts(incident: Incident, folded: tuple[str, ...]) -> list[str]:
    """The labels of the facts still unknown, without the folded regimes. The
    two texts are asked for only once there is a breach to write about."""
    skipped = () if incident.facts.get("personal_data_involved") else TEXT_FACTS
    return [
        f.label
        for f in FACT_FIELDS
        if f.group not in folded and f.name not in skipped and incident.facts.get(f.name) is None
    ]
