"""Loads rulesets from plain YAML data files.

Rules are data, not code, on purpose (see build spec: "Store the criteria
as editable rules with a version number, not as hard-coded logic"). A
customer or an operator can tune thresholds by editing these files and
bumping `version`; no Python change or redeploy of engine logic required.

Each file says from which day it applies. When the law changes, add the new
version beside the old one with the day the change applies from: it can be
installed early, takes over on that day, and older incidents keep the old
version. A correction that should replace a version at once keeps that
version's start date.
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import yaml

from ..clocks.start_dates import in_force
from .models import AtLeast, Combinator, Condition, LogicNode, Rule, RuleRef, RuleSet

RULES_DIR = Path(__file__).parent / "rules"


def _parse_logic(node: dict[str, Any], rules: dict[str, Rule] | None = None) -> LogicNode:
    """`rules` is only given when parsing a ruleset's `decision`, the one
    place where `{rule: <id>}` references are allowed."""

    def parse(child: dict[str, Any]) -> LogicNode:
        return _parse_logic(child, rules)

    if "any" in node:
        return Combinator(kind="any", children=tuple(parse(c) for c in node["any"]))
    if "all" in node:
        return Combinator(kind="all", children=tuple(parse(c) for c in node["all"]))
    if "not" in node:
        return Combinator(kind="not", children=(parse(node["not"]),))
    if "at_least" in node:
        n, children = int(node["at_least"]), tuple(parse(c) for c in node["of"])
        if not 1 <= n <= len(children):
            raise ValueError(f"at_least must be between 1 and {len(children)}, got {n}")
        return AtLeast(n=n, children=children)
    if "rule" in node and rules is not None:
        if node["rule"] not in rules:
            raise ValueError(f"Decision refers to an unknown rule: {node['rule']!r}")
        return RuleRef(rule_id=node["rule"], logic=rules[node["rule"]].logic)
    if "field" in node:
        return Condition(
            field=node["field"], op=node["op"], value=node.get("value"), default=node.get("default")
        )
    raise ValueError(f"Unrecognized logic node: {node!r}")


def parse_ruleset(data: dict[str, Any]) -> RuleSet:
    name = f"{data['framework']} version {data['version']}"
    applies_from = data.get("applies_from")
    if type(applies_from) is not date:  # YAML reads 2027-01-01 as a date
        raise ValueError(f"{name} needs an applies_from date, such as 2027-01-01")
    outcome = data.get("outcome", {})
    rules = tuple(
        Rule(id=r["id"], description=r["description"].strip(), logic=_parse_logic(r["logic"]))
        for r in data["rules"]
    )
    decision = None
    if "decision" in data:
        decision = _parse_logic(data["decision"], {r.id: r for r in rules})
    return RuleSet(
        framework=data["framework"],
        decision=decision,
        version=int(data["version"]),
        applies_from=applies_from,
        title=data.get("title", data["framework"]),
        combinator=data.get("combinator", "any"),
        rules=rules,
        disclaimer=data.get("disclaimer", "").strip(),
        reportable_label=outcome.get("reportable_label", "Reportable"),
        not_reportable_label=outcome.get("not_reportable_label", "Not reportable"),
        needs_human_input_label=outcome.get("needs_human_input_label", "Needs human input"),
    )


def load_ruleset(path: str | Path) -> RuleSet:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return parse_ruleset(data)


def load_ruleset_versions(directory: str | Path = RULES_DIR) -> dict[str, tuple[RuleSet, ...]]:
    """Every version of every *.yaml ruleset in `directory`, by framework."""
    found: dict[str, dict[int, RuleSet]] = {}
    for path in sorted(Path(directory).glob("*.yaml")):
        ruleset = load_ruleset(path)
        versions = found.setdefault(ruleset.framework, {})
        if ruleset.version in versions:
            raise ValueError(f"{ruleset.framework} version {ruleset.version} is there twice: {path.name}")
        versions[ruleset.version] = ruleset
    return {fw: tuple(versions[v] for v in sorted(versions)) for fw, versions in found.items()}


def load_all_rulesets(directory: str | Path = RULES_DIR, *, on: date | None = None) -> dict[str, RuleSet]:
    """The ruleset of each framework that governs an incident of day `on`,
    today unless given."""
    day = on or datetime.now(UTC).date()
    return {fw: in_force(versions, day) for fw, versions in load_ruleset_versions(directory).items()}
