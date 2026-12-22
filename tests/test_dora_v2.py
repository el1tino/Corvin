"""DORA major-incident classification, ruleset version 2.

Checked against Commission Delegated Regulation (EU) 2024/1772:

- Article 8(1): major where the incident has affected critical services
  (Article 6) AND either the Article 9(5)(b) threshold (successful,
  malicious, unauthorised access that may result in data losses) is met,
  or two or more of the other Article 9 thresholds are met.
- Article 6: critical services are affected where the incident hits ICT
  services or systems supporting critical or important functions, or
  supervised financial services, or is itself a successful, malicious and
  unauthorised access.
- Article 9: thresholds are strict ("higher than", "longer than",
  "exceeded"), except geographical spread ("two or more Member States").
"""

import hashlib
from datetime import date
from pathlib import Path

import pytest

from app.rules_engine import Result, evaluate_framework, load_all_rulesets, load_ruleset
from app.rules_engine.loader import RULES_DIR, parse_ruleset
from app.rules_engine.models import AtLeast, Condition, Tri

DORA = load_all_rulesets()["dora"]
V1_PATH = RULES_DIR / "dora_v1.yaml"

# Every Article 9 threshold answered "not met", the gate answered "yes".
BASELINE = {
    "critical_services_affected": True,
    "malicious_unauthorised_access": False,
    "affected_clients_pct": 1,
    "affected_clients_count": 500,
    "affected_financial_counterparts_pct": 1,
    "affected_transactions_count_pct": 1,
    "affected_transactions_value_pct": 1,
    "relevant_clients_or_counterparts_affected": False,
    "reputational_impact": False,
    "incident_duration_hours": 2,
    "downtime_minutes": 30,
    "downtime_affects_critical_functions": True,
    "member_states_affected_count": 1,
    "data_loss_confidentiality": False,
    "data_loss_integrity": False,
    "data_loss_availability": False,
    "data_loss_authenticity": False,
    "data_loss_adverse_impact": False,
    "economic_impact_amount_eur": 1_000,
}

# One change per Article 9 criterion that meets its threshold.
MEETS = {
    "clients": {"affected_clients_pct": 10.5},
    "reputation": {"reputational_impact": True},
    "duration": {"incident_duration_hours": 25},
    "spread": {"member_states_affected_count": 2},
    "data": {"data_loss_integrity": True, "data_loss_adverse_impact": True},
    "economic": {"economic_impact_amount_eur": 100_001},
}


def classify(**changes):
    return evaluate_framework({**BASELINE, **changes}, DORA)


# --- engine: "at least N of" ------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ((True, True, False), Tri.TRUE),  # reached
        ((True, False, False), Tri.FALSE),  # can't reach even in theory
        ((True, None, False), Tri.UNKNOWN),  # the unknown decides it
        ((True, True, None), Tri.TRUE),  # reached whatever the unknown is
        ((False, False, None), Tri.FALSE),  # even a yes would only make one
        ((None, None, None), Tri.UNKNOWN),
    ],
)
def test_at_least_keeps_three_valued_logic(values, expected):
    children = tuple(Condition(field=f"f{i}", op="is_true") for i in range(3))
    facts = {f"f{i}": v for i, v in enumerate(values) if v is not None}
    at_least_two = AtLeast(n=2, children=children)
    assert at_least_two.evaluate(facts) is expected
    assert "AT LEAST 2 OF" in at_least_two.describe()


def test_at_least_in_yaml_and_rule_references():
    ruleset = parse_ruleset(
        {
            "version": 1,
            "framework": "toy",
            "applies_from": date(2025, 1, 17),
            "rules": [
                {"id": "a", "description": "A", "logic": {"field": "a", "op": "is_true"}},
                {"id": "b", "description": "B", "logic": {"field": "b", "op": "is_true"}},
                {"id": "c", "description": "C", "logic": {"field": "c", "op": "is_true"}},
            ],
            "decision": {"at_least": 2, "of": [{"rule": "a"}, {"rule": "b"}, {"rule": "c"}]},
        }
    )
    assert evaluate_framework({"a": True, "b": True}, ruleset).result is Result.REPORTABLE
    assert evaluate_framework({"a": True, "b": False, "c": False}, ruleset).result is Result.NOT_REPORTABLE
    assert evaluate_framework({"a": True, "b": False}, ruleset).result is Result.NEEDS_HUMAN_INPUT
    # Each rule still gets its own line in the explanation.
    assert len(evaluate_framework({"a": True}, ruleset).explanations) == 3


@pytest.mark.parametrize(
    "decision",
    [{"rule": "nope"}, {"at_least": 0, "of": [{"rule": "a"}]}, {"at_least": 2, "of": [{"rule": "a"}]}],
)
def test_loader_rejects_bad_decisions(decision):
    with pytest.raises(ValueError):
        parse_ruleset(
            {
                "version": 1,
                "framework": "toy",
                "applies_from": date(2025, 1, 17),
                "rules": [{"id": "a", "description": "A", "logic": {"field": "a", "op": "is_true"}}],
                "decision": decision,
            }
        )


# --- Article 8 structure ----------------------------------------------------------


def test_version_2_is_the_one_in_use_and_version_1_is_untouched():
    assert DORA.version == 2
    v1 = load_ruleset(V1_PATH)
    assert v1.version == 1 and v1.decision is None
    # Byte-for-byte what was shipped, so old classification runs stay explainable.
    # The one line added since says from when it applies.
    lines = Path(V1_PATH).read_bytes().splitlines(keepends=True)
    shipped = [line for line in lines if not line.startswith(b"applies_from:")]
    assert len(shipped) == len(lines) - 1
    digest = hashlib.sha256(b"".join(shipped)).hexdigest()
    assert digest == "ef8c51b628cd69de197470d58af2e72d4377dcbe98c893f668d7ca11f076f162"
    # A single criterion was enough under v1...
    assert evaluate_framework({"critical_services_affected": True}, v1).result is Result.REPORTABLE


def test_one_threshold_is_not_enough():
    for name, change in MEETS.items():
        assert classify(**change).result is Result.NOT_REPORTABLE, name


@pytest.mark.parametrize(
    ("first", "second"),
    [(a, b) for i, a in enumerate(MEETS) for b in list(MEETS)[i + 1 :]],
)
def test_any_two_thresholds_with_critical_services_is_major(first, second):
    assert classify(**MEETS[first], **MEETS[second]).result is Result.REPORTABLE


def test_two_thresholds_without_critical_services_is_not_major():
    result = classify(critical_services_affected=False, **MEETS["clients"], **MEETS["economic"])
    assert result.result is Result.NOT_REPORTABLE


def test_malicious_unauthorised_access_alone_is_major():
    # Article 9(5)(b) is enough on its own, and Article 6(c) means the access
    # itself counts as affecting critical services.
    assert classify(malicious_unauthorised_access=True).result is Result.REPORTABLE
    result = classify(critical_services_affected=False, malicious_unauthorised_access=True)
    assert result.result is Result.REPORTABLE
    assert "dora.malicious_access" in result.fired_rules


@pytest.mark.parametrize(
    ("change", "meets"),
    [
        ({"affected_clients_pct": 10}, False),
        ({"affected_clients_pct": 10.01}, True),
        ({"affected_clients_count": 100_000}, False),
        ({"affected_clients_count": 100_001}, True),
        ({"affected_financial_counterparts_pct": 10}, False),  # v1 counted this
        ({"affected_financial_counterparts_pct": 30}, False),
        ({"affected_financial_counterparts_pct": 30.5}, True),
        ({"affected_transactions_count_pct": 10}, False),
        ({"affected_transactions_count_pct": 11}, True),
        ({"affected_transactions_value_pct": 10}, False),
        ({"affected_transactions_value_pct": 11}, True),
        ({"relevant_clients_or_counterparts_affected": True}, True),
        ({"incident_duration_hours": 24}, False),
        ({"incident_duration_hours": 24.5}, True),
        ({"downtime_minutes": 120}, False),
        ({"downtime_minutes": 121}, True),
        ({"member_states_affected_count": 2}, True),  # "two or more"
        ({"economic_impact_amount_eur": 100_000}, False),
        ({"economic_impact_amount_eur": 100_000.01}, True),
    ],
)
def test_thresholds_are_strict(change, meets):
    # Paired with one other met threshold, the boundary decides the outcome.
    expected = Result.REPORTABLE if meets else Result.NOT_REPORTABLE
    assert classify(**change, **MEETS["reputation"]).result is expected


def test_downtime_counts_only_for_critical_or_important_functions():
    long_outage = {"downtime_minutes": 600, **MEETS["reputation"]}
    assert classify(**long_outage).result is Result.REPORTABLE
    assert classify(**long_outage, downtime_affects_critical_functions=False).result is Result.NOT_REPORTABLE


def test_data_losses_need_an_adverse_impact():
    # Article 9(5)(a): the impact on data must hurt business objectives or
    # the ability to meet regulatory requirements.
    damaged = {"data_loss_confidentiality": True, **MEETS["reputation"]}
    assert classify(**damaged).result is Result.NOT_REPORTABLE
    assert classify(**damaged, data_loss_adverse_impact=True).result is Result.REPORTABLE


# --- unknown facts ----------------------------------------------------------------


def without(*fields, **changes):
    facts = {**BASELINE, **changes}
    for f in fields:
        facts.pop(f)
    return evaluate_framework(facts, DORA)


def test_unknown_that_could_tip_the_count_needs_a_human():
    result = without("reputational_impact", **MEETS["clients"])
    assert result.result is Result.NEEDS_HUMAN_INPUT
    assert "reputational_impact" in result.missing_fields


def test_unknown_that_cannot_change_the_outcome_is_ignored():
    # Two thresholds already met: the unknown one can't undo that.
    assert without("reputational_impact", **MEETS["clients"], **MEETS["economic"]).result is Result.REPORTABLE
    # No critical service and no malicious access: nothing else matters.
    gate_closed = without("reputational_impact", "incident_duration_hours", critical_services_affected=False)
    assert gate_closed.result is Result.NOT_REPORTABLE
    # Zero thresholds met and only one unknown: one yes would still be one.
    assert without("reputational_impact").result is Result.NOT_REPORTABLE


def test_unknown_gate_needs_a_human_when_thresholds_are_met():
    result = without("critical_services_affected", **MEETS["clients"], **MEETS["economic"])
    assert result.result is Result.NEEDS_HUMAN_INPUT
    assert "critical_services_affected" in result.missing_fields


def test_partly_known_client_criterion_is_unknown_not_false():
    # 5% of clients is below 10%, but the absolute count could still exceed
    # 100,000, so the criterion is open.
    result = without("affected_clients_count", **MEETS["economic"], affected_clients_pct=5)
    assert result.result is Result.NEEDS_HUMAN_INPUT
    assert "affected_clients_count" in result.missing_fields


def test_no_facts_at_all_needs_a_human():
    result = evaluate_framework({}, DORA)
    assert result.result is Result.NEEDS_HUMAN_INPUT
    assert {"critical_services_affected", "malicious_unauthorised_access"} <= set(result.missing_fields)


def test_explanations_name_each_criterion():
    result = classify(**MEETS["clients"], **MEETS["economic"])
    assert {
        "dora.critical_services",
        "dora.clients_counterparts_transactions",
        "dora.economic_impact",
    } <= set(result.fired_rules)
    assert any("Article 9(1)" in e for e in result.explanations)
