"""Fills in the official DORA form (app/drafting/dora_form.py) for an incident.

What Corvin knows already is never asked again: the entity's own details come
from Settings, the figures from the facts and the times and references from
its own records. A person answers the rest once, on the incident's DORA form
page, and every report picks the answers up. They are kept in
`Incident.dora_form` by field number and decide nothing: no classification
and no deadline depends on them.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..clocks.utils import ensure_utc
from ..drafting import dora_form
from ..drafting.dora_form import FIGURES, NO, NO_IMPACT, NOT_AVAILABLE, YES, Entry
from ..drafting.generator import quoted
from ..models import ClassificationRun, CustomerConfig, Draft, DraftStage, Incident, User
from ..plain_text import number_text, readable
from ..schemas.facts import CLIENTS_AFFECTED, RECOVERED_AT, stored_time
from . import clock_service, duty_service, incident_lock, incident_service, permissions
from .permissions import Action

# Field 2.5 for each rule of the DORA rule files that was met. The malicious
# access of Article 9(5)(b) is one of the two thresholds for data losses.
_CRITERION = {
    "dora.clients_counterparts_transactions": dora_form.CRITERIA[0],
    "dora.clients_or_counterparts": dora_form.CRITERIA[0],
    "dora.reputational_impact": dora_form.CRITERIA[1],
    "dora.duration_and_downtime": dora_form.CRITERIA[2],
    "dora.duration_and_criticality": dora_form.CRITERIA[2],
    "dora.geographical_spread": dora_form.CRITERIA[3],
    "dora.data_losses": dora_form.CRITERIA[4],
    "dora.malicious_access": dora_form.CRITERIA[4],
    "dora.critical_services": dora_form.CRITERIA[5],
    "dora.economic_impact": dora_form.CRITERIA[6],
}
_MET = re.compile(r"\[MET\] .* \(([\w.]+)\)", re.DOTALL)

# Field 1.4 where the entity type in Settings leaves no doubt.
_ENTITY_TYPE = {
    "credit_institution": "credit institution",
    "central_counterparty": "central counterparty",
    "trading_venue": "trading venue",
    "investment_firm": "investment firm",
    "insurance_or_reinsurance": "insurance and reinsurance undertaking",
}
# What field 2.10 is for when an incident turns out not to be major (Article 5).
_WITHDRAWAL_REASONS = (
    "why the incident does not meet the criteria for a major incident, at no time met them and is not "
    "expected to"
)
# The texts that are this form.
STAGES = (*dora_form.REPORTS, duty_service.WITHDRAWAL)
# Fields that exist only because of an answer on this form: when that answer
# changes, what was typed in them stays stored but leaves the reports.
_FOLLOW = ("3.24", "3.25", "3.26", "3.29", "3.32", "3.35", "4.3", "4.4")


def entity_type(config: CustomerConfig) -> str:
    """Field 1.4: as set for the form, or as the entity type implies."""
    return config.dora_form_entity_type or _ENTITY_TYPE.get(config.entity_type, "")


def criteria(run: ClassificationRun | None) -> list[str]:
    """Field 2.5: the criteria the confirmed classification found met."""
    lines = ((run.results.get("dora") or {}).get("explanations") or []) if run else []
    met = {_CRITERION.get(found[1]) for line in lines if (found := _MET.fullmatch(line))}
    return [c for c in dora_form.CRITERIA if c in met]


def initial_reference(incident: Incident) -> str | None:
    """Field 3.1: what the authority called it when it got the first report."""
    first = clock_service.earliest_submission(incident, "dora_initial")
    for draft in incident.drafts:
        if first is not None and draft.stage is DraftStage.DORA_INITIAL and draft.submitted_at == first:
            return draft.authority_reference
    return None


def defaults(incident: Incident) -> dict[str, Any]:
    """Answers Corvin can suggest. A person's own answer replaces them."""
    found: dict[str, Any] = {}
    if description := readable(incident.description).strip():
        found["2.4"] = description
    if any(d.framework == "gdpr" and d.submitted_at is not None for d in incident.drafts):
        found["3.31"] = ["Data Protection Authority"]
    cost = incident.facts.get("economic_impact_amount_eur")
    if cost is not None:
        exceeded = "exceeded" if cost > 100_000 else "not exceeded"
        found["4.12"] = (
            f"Costs and losses, actual or likely, of EUR {number_text(cost)}. The threshold is EUR 100000 "
            f"(Delegated Regulation (EU) 2024/1772, Article 9(6)): {exceeded}."
        )
    return found


def _settings(config: CustomerConfig) -> dict[str, str]:
    return {
        "1.2": config.entity_name,
        "1.3": config.dora_lei,
        "1.4": entity_type(config),
        "1.7": config.dora_contact_name,
        "1.8": config.dora_contact_email,
        "1.9": config.dora_contact_phone,
        "1.10": config.dora_second_contact_name,
        "1.11": config.dora_second_contact_email,
        "1.12": config.dora_second_contact_phone,
        "1.13": config.dora_parent_name,
        "1.14": config.dora_parent_lei,
    }


def _from_facts(incident: Incident) -> dict[str, str | None]:
    facts = incident.facts

    def yes_or_no(name: str) -> str | None:
        return {True: YES, False: NO}.get(facts[name]) if name in facts else None

    clients = facts.get("affected_clients_count")
    hours, downtime = facts.get("incident_duration_hours"), facts.get("downtime_minutes")
    return {
        "3.3": dora_form.time_text(stored_time(facts.get(RECOVERED_AT))),
        "3.4": number_text(clients) if clients is not None else None,
        "3.5": dora_form.percentage_text(facts.get("affected_clients_pct")),
        "3.7": dora_form.percentage_text(facts.get("affected_financial_counterparts_pct")),
        "3.8": yes_or_no("relevant_clients_or_counterparts_affected"),
        "3.10": dora_form.percentage_text(facts.get("affected_transactions_count_pct")),
        "3.15": dora_form.duration_text(hours * 60 if hours is not None else None),
        "3.16": dora_form.duration_text(downtime) if downtime else None,
        "3.30": yes_or_no(CLIENTS_AFFECTED) or NOT_AVAILABLE,
        "4.13": dora_form.amount_text(facts.get("economic_impact_amount_eur")),
    }


def _from_records(incident: Incident, run: ClassificationRun | None, stage: str) -> dict[str, str | None]:
    combined = len(incident.combines or [])
    awareness, major = incident.awareness_at, clock_service.dora_classified_as_major_at(incident)
    return {
        "1.1": dora_form.REPORTS[stage][0] if stage in dora_form.REPORTS else dora_form.RECLASSIFIED,
        "1.15": dora_form.CURRENCY,
        "2.1": incident.id,
        "2.2": dora_form.time_text(ensure_utc(awareness) if awareness else None),
        "2.3": dora_form.time_text(ensure_utc(major) if major else None),
        "2.5": "; ".join(criteria(run)) or None,
        "3.1": initial_reference(incident),
        "4.15": (
            f"{combined} non-major incidents with the same apparent root cause count together as this one "
            "major incident (Delegated Regulation (EU) 2024/1772, Article 8(2))."
            if combined
            else None
        ),
    }


def _transactions_affected(incident: Incident, answers: Mapping[str, Any]) -> bool | None:
    group = FIGURES["transactions"]
    said = [c for c in answers.get("3.12") or [] if c in group]
    shares = [
        incident.facts.get(f"affected_transactions_{measure}_pct") for measure in ("count", "value")
    ] + [answers.get("3.9"), answers.get("3.11")]
    if any(shares):
        return True
    if said:
        return said != [NO_IMPACT["transactions"]]
    return False if all(share == 0 for share in shares[:2]) else None


def _needed(
    incident: Incident,
    run: ClassificationRun | None,
    config: CustomerConfig,
    answers: Mapping[str, Any],
    stage: str,
) -> dict[str, bool | None]:
    """The fields Annex II asks for on a condition, and whether it is met.
    None when only a person can tell."""
    met = criteria(run)
    said = answers.get("3.12") or []
    clients, counterparts = (NO_IMPACT[group] not in said for group in ("clients", "financial counterparts"))
    downtime = incident.facts.get("downtime_minutes")
    was_down = bool(downtime) if downtime is not None else None
    geography, data = dora_form.CRITERIA[3] in met, dora_form.CRITERIA[4] in met
    reputation = dora_form.CRITERIA[1] in met
    transactions = _transactions_affected(incident, answers)
    kinds, causes = answers.get("3.23") or [], answers.get("4.2") or []
    cyber = dora_form.CYBER in kinds
    group = True if config.dora_parent_name or config.dora_parent_lei else None
    return {
        "1.5": False,
        "1.6": False,
        "1.13": group,
        "1.14": group,
        "2.6": geography,
        "2.8": None,
        "2.10": True if stage not in dora_form.REPORTS else None,
        "3.1": None,
        "3.3": True if was_down and stage == "dora_final" else None,
        "3.4": clients,
        "3.5": clients,
        "3.6": counterparts,
        "3.7": counterparts,
        "3.8": incident.facts.get("relevant_clients_or_counterparts_affected"),
        "3.9": transactions,
        "3.10": transactions,
        "3.11": transactions,
        "3.13": reputation,
        "3.14": reputation,
        "3.16": was_down,
        "3.18": geography,
        "3.19": geography,
        "3.20": data,
        "3.21": data,
        "3.24": dora_form.OTHER in kinds,
        "3.25": cyber,
        "3.26": cyber and dora_form.OTHER in (answers.get("3.25") or []),
        "3.29": answers.get("3.28") == YES,
        "3.32": dora_form.OTHER in (answers.get("3.31") or []),
        "3.34": True if answers.get("3.33") else None,
        "3.35": cyber,
        "4.3": any(cause in dora_form.ROOT_CAUSE_DETAILS for cause in causes),
        "4.4": any(cause.endswith(": other") for cause in causes),
        "4.9": None,
        "4.10": None,
        "4.11": None,
        "4.15": bool(incident.combines),
        "4.16": bool(incident.combines),
    }


def answers_for(incident: Incident) -> dict[str, Any]:
    """Each asked field with a person's answer, or the one Corvin suggests."""
    return {**defaults(incident), **(incident.dora_form or {})}


def entries(
    incident: Incident, run: ClassificationRun | None, config: CustomerConfig, stage: str
) -> dict[str, Entry]:
    """Every field of the form as it stands for this incident."""
    answers = answers_for(incident)
    known: dict[str, tuple[str | None, str]] = {
        **{n: (v, "Settings") for n, v in _settings(config).items()},
        **{n: (v, "Facts") for n, v in _from_facts(incident).items()},
        **{n: (v, "Corvin") for n, v in _from_records(incident, run, stage).items()},
        "4.1": ("; ".join(dora_form.high_level_causes(answers.get("4.2") or [])), "Field 4.2"),
    }
    needed = _needed(incident, run, config, answers, stage)
    found: dict[str, Entry] = {}
    for field in dora_form.FIELDS:
        text, source = known.get(field.number, (None, ""))
        if field.kind != "given":
            text = dora_form.answer_text(field, answers.get(field.number))
        must = needed.get(field.number, True)
        if must is False and field.number in _FOLLOW:
            text = None
        why = f"needed only if {field.only_if}" if field.only_if else "not needed for this incident"
        if field.number == "3.3":
            why = duty_service.NOT_RECOVERED
        # Alert text and what people typed cannot start a section of their own.
        ask = _WITHDRAWAL_REASONS if field.number == "2.10" and stage == duty_service.WITHDRAWAL else ""
        found[field.number] = Entry(field, quoted(readable(text)) if text else None, must, why, source, ask)
    return found


def missing(
    incident: Incident, run: ClassificationRun | None, config: CustomerConfig, stage: str
) -> list[Entry]:
    """What the report `stage` still lacks, in the form's order. Field 4.1
    follows from 4.2, so only 4.2 is missing."""
    report = dora_form.for_report(entries(incident, run, config, stage), stage)
    return [entry for entry in report if entry.missing and entry.field.number != "4.1"]


class FormNotNeeded(ValueError):
    """The incident owes no DORA report."""

    def __init__(self) -> None:
        super().__init__("The DORA form is for an incident that is confirmed as major under DORA")


class AnswersRefused(ValueError):
    """Answers that cannot go on the form: why, by field number."""

    def __init__(self, errors: dict[str, str]):
        self.errors = errors
        super().__init__(". ".join(errors.values()))


def report_due(incident: Incident, run: ClassificationRun | None) -> str:
    """The report the form is being filled in for: the withdrawal when that
    is owed, else the first report not sent yet, else the last one."""
    available = duty_service.available_stages(incident, run).get("dora", [])
    if duty_service.WITHDRAWAL in available:
        return duty_service.WITHDRAWAL
    reports = [stage for stage in dora_form.REPORTS if stage in available]
    if not reports:
        raise FormNotNeeded
    unsent = [stage for stage in reports if clock_service.earliest_submission(incident, stage) is None]
    return (unsent or reports[-1:])[0]


@dataclass(frozen=True)
class FormStatus:
    """The form for the report that is due, what that report lacks, and its
    newest draft if that is not sent and says something else than the form."""

    stage: str
    missing: list[Entry]
    outdated: Draft | None


def status(incident: Incident, run: ClassificationRun | None, config: CustomerConfig) -> FormStatus | None:
    """None when the incident owes no DORA report."""
    try:
        stage = report_due(incident, run)
    except FormNotNeeded:
        return None
    drafts = [draft for draft in incident.drafts if draft.stage == stage]
    newest = max(drafts, key=lambda draft: draft.version, default=None)
    if newest is not None and (
        newest.lifecycle not in ("drafted", "approved")
        or set(report_text(incident, run, config, stage).splitlines()) <= set(newest.content.splitlines())
    ):
        newest = None
    return FormStatus(stage, missing(incident, run, config, stage), newest)


def version(incident: Incident) -> str:
    """What the page shows, to notice a change made meanwhile (`seen`)."""
    return incident_lock.version_of(incident.dora_form or {})


def save(
    db: Session,
    incident: Incident,
    values: Mapping[str, Any],
    *,
    actor: User,
    home: str = "",
    seen: str | None = None,
    refused: Mapping[str, str] | None = None,
) -> list[str]:
    """Store the answers in `values`, by field number; None takes one away and
    a field left out keeps its answer. Returns the numbers that changed.

    Raises AnswersRefused, changing nothing, when an answer cannot go on the
    form. `home` is the entity's own country, and `refused` what the caller
    could not even read, to be told with the rest."""
    permissions.require(actor, Action.EDIT_FACTS)
    incident_lock.hold_open(db, incident)
    report_due(incident, incident_service.latest_confirmed_run(incident))
    before = dict(incident.dora_form or {})
    after = dict(before)
    suggested = defaults(incident)
    errors = dict(refused or {})
    for number, value in values.items():
        try:
            answer = dora_form.clean(number, value, home=home)
        except dora_form.AnswerError as exc:
            errors[number] = str(exc)
            continue
        # Kept only when it says more than the incident itself does.
        if answer is None or answer == suggested.get(number):
            after.pop(number, None)
        else:
            after[number] = answer
    if errors:
        raise AnswersRefused(errors)
    changed = [f.number for f in dora_form.ASKED if before.get(f.number) != after.get(f.number)]
    if not changed:
        return []
    if seen and seen != version(incident):
        raise incident_lock.ChangedMeanwhile(
            incident.id,
            "Nothing saved: someone else filled in the DORA form while you had the page open. Open the form "
            "again to see it as it is now. Your browser's Back button shows what you typed",
            at="dora-form",
        )
    incident.dora_form = {f.number: after[f.number] for f in dora_form.ASKED if f.number in after}
    append_event(
        db,
        event_type="incident.dora_form_saved",
        summary=(
            f"{actor.display_label()} filled in the DORA form: "
            f"field{'' if len(changed) == 1 else 's'} {', '.join(changed)}"
        ),
        payload={"changes": {n: {"from": before.get(n), "to": after.get(n)} for n in changed}},
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    db.refresh(incident)
    return changed


def is_shown(entry: Entry) -> bool:
    """Whether the page asks for a field now. One that cannot apply is
    folded away, except a follow-up to another answer on the same page."""
    return entry.needed is not False or entry.field.number in _FOLLOW


def report_text(incident: Incident, run: ClassificationRun | None, config: CustomerConfig, stage: str) -> str:
    return dora_form.lines(dora_form.for_report(entries(incident, run, config, stage), stage))


def blank_text(config: CustomerConfig, stage: str) -> str:
    """The form on paper."""
    known = {n: v for n, v in _settings(config).items() if v}
    known |= {"1.1": dora_form.REPORTS[stage][0], "1.15": dora_form.CURRENCY}
    text = dora_form.blank_lines(stage, known)
    if stage == "dora_initial":
        return text
    return f"Send the forms of the earlier reports again with this one, brought up to date.\n\n{text}"
