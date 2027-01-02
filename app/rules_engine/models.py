"""Pure-Python data model for the classification rules engine.

No web or database dependencies live here on purpose: this package is the
core differentiator (see build spec) and must stay fully unit-testable in
isolation from FastAPI/SQLAlchemy.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass, replace
from datetime import date
from enum import StrEnum
from typing import Any


class Tri(StrEnum):
    """Three-valued logic result for a single condition or rule."""

    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


class Result(StrEnum):
    """The three outcomes the engine may report for a framework."""

    REPORTABLE = "reportable"
    NOT_REPORTABLE = "not_reportable"
    NEEDS_HUMAN_INPUT = "needs_human_input"


# Facts are deliberately a plain dict[str, Any] rather than a rigid schema:
# rule authors add new fields over time and the engine must not need a code
# change to consume them. `IncidentFacts` documents the conventional shape.
IncidentFacts = dict[str, Any]


@dataclass(frozen=True)
class Condition:
    """A single leaf condition: `field <op> value`.

    A field that is absent from the facts dict (or explicitly None)
    evaluates to Tri.UNKNOWN rather than False: an unanswered question,
    not a negative answer. `default` is for the rare question that need not
    be answered: the value it then counts as.
    """

    field: str
    op: str
    value: Any = None
    default: Any = None

    _OPS = {
        "eq": lambda a, b: a == b,
        "ne": lambda a, b: a != b,
        "gt": lambda a, b: a > b,
        "gte": lambda a, b: a >= b,
        "lt": lambda a, b: a < b,
        "lte": lambda a, b: a <= b,
        "in": lambda a, b: a in b,
        "not_in": lambda a, b: a not in b,
        "contains": lambda a, b: b in a,
        "is_true": lambda a, _b: bool(a) is True,
        "is_false": lambda a, _b: bool(a) is False,
    }

    def _answer(self, facts: IncidentFacts) -> Any:
        answer = facts.get(self.field)
        return self.default if answer is None else answer

    def evaluate(self, facts: IncidentFacts) -> Tri:
        answer = self._answer(facts)
        if answer is None:
            return Tri.UNKNOWN
        fn = self._OPS.get(self.op)
        if fn is None:
            raise ValueError(f"Unknown condition operator: {self.op!r}")
        try:
            return Tri.TRUE if fn(answer, self.value) else Tri.FALSE
        except TypeError:
            # Comparing incompatible types (e.g. None slipped through, or a
            # string vs a number) is treated as "can't tell" rather than a
            # crash; the engine must degrade to needs_human_input, never 500.
            return Tri.UNKNOWN

    def missing_fields(self, facts: IncidentFacts) -> set[str]:
        return {self.field} if self._answer(facts) is None else set()

    def describe(self) -> str:
        return f"{self.field} {self.op} {self.value!r}"


@dataclass(frozen=True)
class Combinator:
    """`any`, `all`, or `not` composition of child logic nodes."""

    kind: str  # "any" | "all" | "not"
    children: tuple[LogicNode, ...]

    def evaluate(self, facts: IncidentFacts) -> Tri:
        results = [c.evaluate(facts) for c in self.children]
        if self.kind == "not":
            (r,) = results
            if r is Tri.UNKNOWN:
                return Tri.UNKNOWN
            return Tri.FALSE if r is Tri.TRUE else Tri.TRUE
        if self.kind == "any":
            if Tri.TRUE in results:
                return Tri.TRUE
            if Tri.UNKNOWN in results:
                return Tri.UNKNOWN
            return Tri.FALSE
        if self.kind == "all":
            if Tri.FALSE in results:
                return Tri.FALSE
            if Tri.UNKNOWN in results:
                return Tri.UNKNOWN
            return Tri.TRUE
        raise ValueError(f"Unknown combinator kind: {self.kind!r}")

    def missing_fields(self, facts: IncidentFacts) -> set[str]:
        out: set[str] = set()
        for c in self.children:
            out |= c.missing_fields(facts)
        return out

    def describe(self) -> str:
        joiner = {"any": " OR ", "all": " AND "}.get(self.kind, " ")
        if self.kind == "not":
            return f"NOT ({self.children[0].describe()})"
        return "(" + joiner.join(c.describe() for c in self.children) + ")"


@dataclass(frozen=True)
class AtLeast:
    """True when at least `n` children are true, in three-valued logic.

    Unknown children count against the result only when they could change
    it: TRUE once `n` children are known true, FALSE once even every
    unknown turning out true could not reach `n`, UNKNOWN in between. So an
    unanswered fact leads to "needs human input" exactly when its answer
    matters, never otherwise.
    """

    n: int
    children: tuple[LogicNode, ...]

    def evaluate(self, facts: IncidentFacts) -> Tri:
        results = [c.evaluate(facts) for c in self.children]
        true = results.count(Tri.TRUE)
        unknown = results.count(Tri.UNKNOWN)
        if true >= self.n:
            return Tri.TRUE
        if true + unknown < self.n:
            return Tri.FALSE
        return Tri.UNKNOWN

    def missing_fields(self, facts: IncidentFacts) -> set[str]:
        out: set[str] = set()
        for c in self.children:
            out |= c.missing_fields(facts)
        return out

    def describe(self) -> str:
        return f"AT LEAST {self.n} OF (" + "; ".join(c.describe() for c in self.children) + ")"


@dataclass(frozen=True)
class RuleRef:
    """A named rule used inside a ruleset's `decision`, so the decision can
    combine criteria while each criterion keeps its own explanation line."""

    rule_id: str
    logic: LogicNode

    def evaluate(self, facts: IncidentFacts) -> Tri:
        return self.logic.evaluate(facts)

    def missing_fields(self, facts: IncidentFacts) -> set[str]:
        return self.logic.missing_fields(facts)

    def describe(self) -> str:
        return self.rule_id


LogicNode = Condition | Combinator | AtLeast | RuleRef


def _pruned(node: LogicNode, ids: Collection[str]) -> LogicNode:
    if not isinstance(node, Combinator):
        return node
    kept = (c for c in node.children if not (isinstance(c, RuleRef) and c.rule_id in ids))
    return replace(node, children=tuple(_pruned(c, ids) for c in kept))


@dataclass(frozen=True)
class Rule:
    """One named, explainable criterion within a framework's ruleset."""

    id: str
    description: str
    logic: LogicNode

    def evaluate(self, facts: IncidentFacts) -> Tri:
        return self.logic.evaluate(facts)

    def missing_fields(self, facts: IncidentFacts) -> set[str]:
        return self.logic.missing_fields(facts)


@dataclass(frozen=True)
class RuleSet:
    """All rules for one regulatory framework, at one editable version."""

    framework: str
    version: int
    # The first day it governs new incidents (app/clocks/start_dates.py).
    applies_from: date
    title: str
    combinator: str  # "any" | "all": how rule outcomes combine to a verdict
    rules: tuple[Rule, ...]
    disclaimer: str = ""
    # How rule outcomes combine into the verdict when a plain any/all is not
    # enough (e.g. DORA: a gate AND either one rule OR at least two others).
    # When set, it replaces `combinator`.
    decision: LogicNode | None = None
    reportable_label: str = ""
    not_reportable_label: str = ""
    needs_human_input_label: str = ""

    def without(self, ids: Collection[str]) -> RuleSet:
        """This ruleset for someone whom the rules in `ids` do not bind. They
        also leave the `decision`, where they may only be one of several
        alternatives: an `any` still has others to choose from."""
        if not ids:
            return self
        return replace(
            self,
            rules=tuple(rule for rule in self.rules if rule.id not in ids),
            decision=self.decision and _pruned(self.decision, ids),
        )


@dataclass
class FrameworkEvaluation:
    """The engine's verdict for one framework on one incident."""

    framework: str
    ruleset_version: int
    result: Result
    fired_rules: list[str]
    not_fired_rules: list[str]
    indeterminate_rules: list[str]
    missing_fields: list[str]
    explanations: list[str]
    label: str
