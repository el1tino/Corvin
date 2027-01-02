"""Reviews of a confirmed decision after a material change to the facts
(brief item C3).

A change is material for a regime when re-running that regime's rules on
the new facts gives a different result, when a criterion is newly met or no
longer met (a threshold crossed either way), or when one of the facts in
WATCHED_FACTS changes. Each reason is one plain sentence; a watched fact is
only named when no result or criterion change already explains the regime.
Regimes the governing decision found not applicable are skipped: their
profile is frozen, so new facts can't make them apply.

A material change opens a review: the incident goes back to awaiting
sign-off, the review gets its own clock (REVIEW_WINDOW_MINUTES, default 4
hours) and the reminder job alerts the team, naming the person who
confirmed the decision under review. The confirmed decision keeps governing
the deadlines until a named person confirms a run again, which closes the
review as "re-confirmed" (same results) or "replaced".

This module decides and records; incident_service re-runs the rules and
calls it. It never imports incident_service.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..config import get_settings
from ..laws import law_name
from ..models import ClassificationRun, Incident, IncidentStatus
from ..plain_text import number_text

# Facts that are material for a regime even when its result and criteria
# stay the same: the brief's examples (C3) that the rules don't already
# capture. A further Member State matters once the geographical criterion
# (2024/1772 Art. 9(4)) is met; malicious access is a criterion of its own
# in DORA ruleset v2 but not in v1; GDPR's high-risk answer decides whether
# individuals must be told (Art. 34(1)), which no rule's result shows. The
# brief's fourth example, special-category data, has no fact yet.
WATCHED_FACTS: dict[str, dict[str, str]] = {
    "dora": {
        "member_states_affected_count": "EU Member States affected",
        "malicious_unauthorised_access": "malicious and unauthorised access",
    },
    "gdpr": {
        "breach_likely_high_risk_to_individuals": "likely high risk to the people affected (Art. 34)",
    },
}


class ReviewOpenError(Exception):
    """The incident's decision is under review, so it can't be closed."""


class ProposalPendingError(Exception):
    """Facts from a repeat alert wait to be accepted or rejected."""


def _result_text(result: str) -> str:
    return result.replace("_", " ")


def value_text(value: Any) -> str:
    if value is None:
        return "unknown"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return number_text(value) if isinstance(value, int | float) else str(value)


def _rule_text(rule_id: str, *runs: dict) -> str:
    """The first sentence of the rule's description, from the explanations
    the engine wrote ("[MET] <description> (<rule id>)"); the id itself if
    none says."""
    pattern = re.compile(r"^\[[A-Z ]+\] (.*) \(" + re.escape(rule_id) + r"\)")
    for result in runs:
        for line in result.get("explanations", []):
            match = pattern.match(line)
            if match:
                return match.group(1).split(". ", 1)[0].rstrip(".")
    return rule_id


def material_changes(governing: ClassificationRun, results: dict, facts: dict) -> list[str]:
    """Why `results` (the rules re-run on `facts`) are a material change
    from the governing decision, one sentence per change; empty if none."""
    reasons: list[str] = []
    for framework, before in governing.results.items():
        after = results.get(framework)
        if after is None or before["result"] == "not_applicable":
            continue
        name = law_name(framework)
        found = len(reasons)
        if after["result"] != before["result"]:
            reasons.append(
                f"{name}: was {_result_text(before['result'])}, now {_result_text(after['result'])}"
            )
        fired_before, fired_after = set(before["fired_rules"]), set(after["fired_rules"])
        for rule_id in sorted(fired_after - fired_before):
            reasons.append(f"{name}: criterion now met: {_rule_text(rule_id, after, before)}")
        for rule_id in sorted(fired_before - fired_after):
            state = "now unknown" if rule_id in after.get("indeterminate_rules", []) else "no longer met"
            reasons.append(f"{name}: criterion {state}: {_rule_text(rule_id, before, after)}")
        if len(reasons) > found:
            continue  # the result or a criterion already says why; a watched fact would repeat it
        for fact, label in WATCHED_FACTS.get(framework, {}).items():
            old, new = governing.facts_snapshot.get(fact), facts.get(fact)
            if old != new:
                reasons.append(f"{name}: {label} was {value_text(old)}, now {value_text(new)}")
    return reasons


def frameworks_in(reasons: list[str]) -> list[str]:
    """The regimes the reasons are about, in order: "DORA", "GDPR"."""
    seen: list[str] = []
    for reason in reasons:
        framework = reason.split(":", 1)[0]
        if framework not in seen:
            seen.append(framework)
    return seen


def owner(incident: Incident, governing: ClassificationRun | None) -> str:
    """Who owns the decision under review: whoever confirmed it."""
    confirmer = governing.confirmed_by if governing else None
    confirmer = confirmer or incident.confirmed_by
    return confirmer.full_name if confirmer else "nobody recorded"


def open_or_update(
    db: Session,
    incident: Incident,
    *,
    reasons: list[str],
    governing: ClassificationRun,
    trigger: str,
    actor_id: str | None,
    actor_label: str,
    now: datetime,
) -> None:
    """Open a review, or record new reasons on the one already open. A
    second change keeps the first review's clock."""
    incident.status = IncidentStatus.PENDING_CONFIRMATION
    incident.review_reasons = reasons
    payload: dict[str, Any] = {"reasons": reasons, "trigger": trigger, "governing_run_id": governing.id}
    if incident.review_opened_at is None:
        due_at = now + timedelta(minutes=get_settings().review_window_minutes)
        incident.review_opened_at, incident.review_due_at = now, due_at
        event_type = "review.opened"
        summary = (
            f"Classification under review after {trigger}: {'; '.join(reasons)}. "
            "The confirmed decision still governs the deadlines."
        )
    else:
        event_type = "review.updated"
        summary = f"Classification review updated after {trigger}: {'; '.join(reasons)}"
    payload["due_at"] = incident.review_due_at.isoformat() if incident.review_due_at else None
    append_event(
        db,
        event_type=event_type,
        summary=summary,
        payload=payload,
        incident_id=incident.id,
        actor_id=actor_id,
        actor_label=actor_label,
    )


def close(
    db: Session,
    incident: Incident,
    *,
    run: ClassificationRun,
    previous: ClassificationRun | None,
    actor_id: str,
    actor_label: str,
) -> None:
    """Close the open review now that `run` is confirmed."""
    same = previous is not None and previous.results == run.results
    outcome = "re-confirmed" if same else "replaced"
    incident.review_opened_at = None
    incident.review_due_at = None
    incident.review_reasons = None
    append_event(
        db,
        event_type="review.closed",
        summary=f"{actor_label} {outcome} the classification under review",
        payload={
            "outcome": outcome,
            "classification_run_id": run.id,
            "previous_run_id": previous.id if previous else None,
        },
        incident_id=incident.id,
        actor_id=actor_id,
        actor_label=actor_label,
    )
