"""How the incident page words what the services return: facts as on the
form, and the engine's explanations without their brackets."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, NamedTuple

from ..clocks.utils import to_local
from ..laws import law_name
from ..models import Incident
from ..schemas.config import REGIMES
from ..schemas.facts import (
    FACT_FIELDS,
    PERSONAL_DATA,
    TEXT_FACTS,
    TRUST_SERVICES_AFFECTED,
    FactField,
    fields_of,
    stored_time,
)
from ..services import profile_service, review_service, uk_service
from ..services.next_step_service import fact_label

# Each law's group of facts, in the order pages show them.
FACT_GROUPS = {law_name(regime): regime for regime in REGIMES}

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
        found["text"],
        found["state"].lower(),
        found["rule"],
        [fact_label(name, found["rule"].partition(".")[0]) for name in missing],
    )


def fact_value(value: Any, kind: str, tz: str) -> str:
    if kind == "time" and (moment := stored_time(value)):
        return to_local(moment, tz).strftime("%Y-%m-%d %H:%M %Z")
    text = review_service.value_text(value)
    if kind == "number" and text.replace(".", "", 1).isdecimal():
        whole, _, rest = text.partition(".")  # 150 000, as EU texts group digits
        return f"{int(whole):,}".replace(",", "\u00a0") + (f".{rest}" if rest else "")
    return f"{text}%" if kind == "percent" else text.capitalize() if kind == "yesno" else text


class Asked(NamedTuple):
    """One law's questions on a form."""

    group: str
    regime: str
    # A law the organisation is not assessed under: closed on the page.
    folded: bool
    fields: tuple[FactField, ...]


def fact_groups(facts: dict, tz: str, asked: list[Asked]) -> list[tuple[str, list[tuple[str, str, bool]]]]:
    """The known facts by regime, in form order, as (label, value, whether
    it is a text to read rather than a figure). One that two laws ask for is
    shown under the law of the organisation's own country."""
    own = {questions.group for questions in asked}
    theirs = {f.name for group in own for f in fields_of(group)}
    groups = [
        (
            group,
            [
                (f.label, fact_value(facts[f.name], f.kind, tz), f.kind == "text")
                for f in fields_of(group)
                if facts.get(f.name) is not None and (group in own or f.name not in theirs)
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


def asked_of(profile: dict, facts: dict | None = None) -> list[Asked]:
    """What the forms ask this organisation, by the laws of its country and,
    for an incident, what is known of it."""
    applicability, skipped = profile_service.applicability(profile), uk_service.not_asked(profile, facts)
    if not profile.get("nis2_trust_services"):
        skipped |= {TRUST_SERVICES_AFFECTED}
    return [
        Asked(
            group,
            regime,
            not applicability.applies(regime),
            tuple(f for f in fields_of(group) if f.name not in skipped),
        )
        for group, regime in FACT_GROUPS.items()
        if applicability.covers(regime)
    ]


def not_shown(facts: dict, asked: list[Asked]) -> dict[str, Any]:
    """Stored facts the form has no box for, since they are about another
    country's law or a question this firm is not asked."""
    shown = {f.name for questions in asked for f in questions.fields}
    return {f.name: facts[f.name] for f in FACT_FIELDS if f.name in facts and f.name not in shown}


def unknown_facts(incident: Incident, asked: list[Asked]) -> list[str]:
    """The labels of the facts still unknown, without the folded laws. The
    texts are asked for only once there is a breach to write about."""
    skipped = () if incident.facts.get(PERSONAL_DATA) else TEXT_FACTS
    return [
        f.label
        for questions in asked
        if not questions.folded
        for f in questions.fields
        if f.name not in skipped and incident.facts.get(f.name) is None
    ]
