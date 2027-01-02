"""Fills in the FCA and PRA form (app/drafting/uk_form.py) for an incident.

The firm's own details come from Settings, the kind and the times from the
facts, and the triggers from the confirmed decision. What a person answers is
kept in `Incident.uk_form` by field key. What the forms share is in
official_form.py.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ..clocks.utils import ensure_utc
from ..drafting import form, uk_form
from ..drafting.form import NO, YES, Entry, FormField
from ..drafting.generator import quoted
from ..laws import UK_FIRMS, UK_INCIDENT, provides_payment_services
from ..models import ClassificationRun, CustomerConfig, Incident
from ..plain_text import one_line, readable
from ..schemas.facts import OWN_SOUNDNESS, PAYMENTS_AFFECTED, RESOLVED_AT, stored_time
from . import clock_service, duty_service, uk_service
from .clock_service import UK_FINAL, UK_FIRST, UK_UPDATE
from .official_form import FormNotNeeded, OfficialForm

# The trigger on the form for each threshold of the rule file, in the form's
# order, and the regulators it is for.
_SOUNDNESS = "uk_incident.safety_and_soundness"
_TRIGGERS = {
    _SOUNDNESS: (uk_form.TRIGGERS[0], ("FCA", "PRA")),
    "uk_incident.financial_stability": (uk_form.TRIGGERS[1], ("PRA",)),
    "uk_incident.policyholder_protection": (uk_form.TRIGGERS[3], ("PRA",)),
    "uk_incident.consumer_harm": (uk_form.TRIGGERS[4], ("FCA",)),
    "uk_incident.market": (uk_form.TRIGGERS[5], ("FCA",)),
}
_KINDS = {"uk_service_disrupted": uk_form.DISRUPTION, "uk_data_affected": uk_form.DATA_LOSS}

WITHDRAWN = (
    "This report withdraws the incident: it was reported, and is found not to meet any of the thresholds "
    "after all."
)
# Why a field is empty, as a report and the page say it.
_OPTIONAL = "optional in this report"
_NOT_SAID = (
    "part of the final report, but the rules do not say whether one that withdraws an incident needs it"
)
_ONCE_RESOLVED = "asked once the incident is resolved"
_LATER = "asked in a later report"
_NOT_HERE = "not part of this report"
_PORTAL = {
    "report_time": "filled in by the regulators' online form",
    "duration": "filled in by the regulators' online form",
    "documents": "attached in the regulators' online form, if there are any",
}
# A follow-up to another answer on the same page.
_FOLLOW = ("related_id", "supplier", "supplier_lei", "tolerance")


def _settings(config: CustomerConfig) -> dict[str, str]:
    return {
        "firm_name": config.entity_name,
        "frn": config.uk_frn,
        "lei": config.dora_lei,
        "parent_name": config.dora_parent_name,
        "parent_frn": config.uk_parent_frn,
        "contact_name": config.dora_contact_name,
        "contact_email": config.dora_contact_email,
        "contact_phone": config.dora_contact_phone,
        "contact_role": config.uk_contact_role,
        "contact_department": config.uk_contact_department,
        "second_name": config.dora_second_contact_name,
        "second_email": config.dora_second_contact_email,
        "second_phone": config.dora_second_contact_phone,
        "second_role": config.uk_second_contact_role,
        "second_department": config.uk_second_contact_department,
    }


def _withdraws(run: ClassificationRun, stage: str) -> bool:
    return stage == UK_FINAL and run.results.get(UK_INCIDENT, {}).get("result") == "not_reportable"


def _triggers(incident: Incident, run: ClassificationRun, stage: str) -> list[str]:
    """The thresholds it was found to meet, in the form's order. A report that
    withdraws an incident names those it was reported for."""
    decision: ClassificationRun | None = run
    if _withdraws(run, stage):
        last = duty_service.uk_reports(incident, UK_FIRST, UK_UPDATE)[-1]
        decision = clock_service.decision_at(incident, duty_service.sent_at(last))
    met = duty_service.uk_thresholds(decision)
    return [rule for rule in _TRIGGERS if rule in met]


def told(
    incident: Incident, run: ClassificationRun, profile: Mapping[str, Any], stage: str
) -> tuple[list[str], str]:
    """Which of the two regulators gets this report, and where that comes
    from. While nobody has said whose soundness is at risk, both do. One that
    has an earlier report gets the later ones too (SUP 15.18.8R and 15.18.9R,
    Regulatory Reporting 25.3 and 25.4)."""
    firm = UK_FIRMS.get(profile.get("entity_type") or "")
    both = ("FCA", "PRA") if firm is not None and firm.pra else ("FCA",)
    triggers = _triggers(incident, run, stage)
    for_rule = {rule: _TRIGGERS[rule][1] for rule in triggers}
    if _SOUNDNESS in for_rule and incident.facts.get(OWN_SOUNDNESS) is False:
        for_rule[_SOUNDNESS] = ("FCA",)
    get_it = {a for them in for_rule.values() for a in them}
    for report in duty_service.uk_reports(incident, UK_FIRST, UK_UPDATE):
        get_it |= uk_form.sent_to(report.content)
    asked = OWN_SOUNDNESS not in uk_service.not_asked(profile, incident.facts)
    return [a for a in both if a in get_it], "Facts" if asked else "Corvin"


def _from_records(
    incident: Incident, run: ClassificationRun, profile: Mapping[str, Any], stage: str
) -> dict[str, tuple[str | None, str]]:
    facts = incident.facts
    triggers = _triggers(incident, run, stage)
    authorities, source = told(incident, run, profile, stage)
    resolved_at = stored_time(facts.get(RESOLVED_AT))
    status = uk_form.RESOLVED if resolved_at else uk_form.OPEN
    first = duty_service.uk_reports(incident, UK_FIRST)[:1]
    answer = facts.get(PAYMENTS_AFFECTED)
    pays = None if answer is None else YES if answer else NO
    return {
        "incident_id": (incident.id, "Corvin"),
        "authority_id": (first[0].authority_reference if first else None, "Corvin"),
        "authority": ("; ".join(authorities) or None, source),
        "status": (uk_form.CLOSED if stage == UK_FINAL else status, "Corvin"),
        "trigger": ("; ".join(_TRIGGERS[rule][0] for rule in triggers) or None, "Corvin"),
        "psr": (pays, "Facts") if provides_payment_services(profile) else (NO, "Corvin"),
        "type": (
            "; ".join(kind for fact, kind in _KINDS.items() if facts.get(fact) is True) or None,
            "Facts",
        ),
        "title": (one_line(incident.title), "Corvin"),
        "detected": (uk_form.time_text(ensure_utc(incident.detected_at or incident.created_at)), "Corvin"),
        "resolved": (uk_form.time_text(resolved_at), "Facts"),
    }


class UkForm(OfficialForm):
    name = "FCA/PRA form"
    about = "Copy it into the regulators' online form (FCA Handbook, SUP 15 Annex 15)."
    used_by = "every report you send uses"
    page = "uk-form"
    column = "uk_form"
    asked = uk_form.ASKED
    stages = uk_form.PHASES

    def clean(self, key: str, value: Any, *, home: str) -> Any:
        return uk_form.clean(key, value)

    def defaults(self, incident: Incident) -> dict[str, Any]:
        found: dict[str, Any] = {}
        if description := readable(incident.description).strip():
            found["description"] = description
        if any(d.framework == "gdpr" and d.submitted_at is not None for d in incident.drafts):
            found["other_bodies"] = "The data protection regulator, as a personal data breach."
        return found

    def report_due(self, incident: Incident, run: ClassificationRun | None) -> str:
        """The first report until it is sent, then the update while the
        incident is open or the update is owed, then the final report."""
        available = duty_service.available_stages(incident, run).get(UK_INCIDENT, [])
        if not available:
            raise FormNotNeeded("The FCA/PRA form is for an incident that is confirmed as reportable to them")
        if available == [UK_FINAL] or UK_UPDATE not in available:
            return available[0]
        update_owed = any(duty.stage == UK_UPDATE for duty in duty_service.owed(incident, run))
        return UK_UPDATE if update_owed or UK_FINAL not in available else UK_FINAL

    def entries(
        self, incident: Incident, run: ClassificationRun, config: CustomerConfig, stage: str
    ) -> dict[str, Entry]:
        profile = clock_service.clock_profile(incident, run)
        short = not duty_service.sends_detailed_report(incident, run)
        resolved = stored_time(incident.facts.get(RESOLVED_AT)) is not None
        withdrawn = _withdraws(run, stage)
        answers = self.answers_for(incident)
        known = {
            **{key: (value, "Settings") for key, value in _settings(config).items()},
            **_from_records(incident, run, profile, stage),
        }
        # One empty set of questions follows the services already there.
        used, free = form.rows_shown(answers, "service", uk_form.SERVICES)
        found: dict[str, Entry] = {}
        for field in uk_form.FIELDS:
            rule = field.rule(stage, short=short)
            if rule == "." or (field.service and field.service not in (*used, free)):
                continue
            text, source = known.get(field.key, (None, ""))
            if field.kind not in ("given", "portal"):
                text = uk_form.answer_text(field, answers.get(field.key))
            if withdrawn and field.key == "description":
                text = f"{WITHDRAWN}\n{text}" if text else WITHDRAWN
            needed = uk_form.asked_for(rule, resolved=resolved, pays=provides_payment_services(profile))
            due, why = needed is not False, _OPTIONAL
            if field.key in _PORTAL:
                needed, why = None, _PORTAL[field.key]
            elif not due:
                needed, why = _asked_later(field, stage, rule, short=short)
            elif (applies := _applies(field, answers, known)) is not True:
                needed, due, why = applies, applies is None, f"needed only if {field.only_if}"
            elif withdrawn and needed and not field.rules.startswith("M"):
                needed, why = None, _NOT_SAID
            if field.service == free and used:
                needed, due = None, False
            # Alert text and what people typed cannot start a section of their own.
            shown = quoted(readable(text)) if text else None
            found[field.key] = Entry(field, shown, needed, why, source, due=due)
        return found

    def is_shown(self, entry: Entry) -> bool:
        return super().is_shown(entry) or entry.field.key.rpartition(".")[2] in _FOLLOW

    def choice_groups(self, field: FormField) -> list[tuple[str, list[tuple[str, str]]]]:
        return uk_form.choice_groups(field)

    def listed(self, keys: list[str]) -> str:
        return "; ".join(uk_form.BY_KEY[key].label for key in keys)


def _asked_later(field: uk_form.UkField, stage: str, rule: str, *, short: bool) -> tuple[bool | None, str]:
    """Whether a field that this report does not have belongs in a later one,
    and when."""
    if rule == "N3":
        return None, _ONCE_RESOLVED
    later = () if short or rule == "O*" else uk_form.PHASES[uk_form.PHASES.index(stage) + 1 :]
    if any(field.rule(phase, short=False) != "N" for phase in later):
        return None, _LATER
    return False, _NOT_HERE


def _applies(
    field: uk_form.UkField, answers: Mapping[str, Any], known: Mapping[str, tuple[str | None, str]]
) -> bool | None:
    """Whether the condition of a field that has one is met. None when only a
    person can tell."""
    key = field.key.rpartition(".")[2]
    if key in ("supplier", "supplier_lei"):
        return answers.get("origin") == uk_form.THIRD_PARTY
    if key == "related_id":
        return answers.get("related") is True
    if key == "tolerance":
        important = answers.get(f"service{field.service}.important")
        return None if important is None else important == YES
    if field.only_if:
        return True if known.get(key, (None, ""))[0] else None
    return True


FORM = UkForm()


def blank_text(config: CustomerConfig, stage: str, *, short: bool) -> str:
    """The form on paper."""
    known = {key: value for key, value in _settings(config).items() if value}
    return uk_form.blank_lines(stage, known, short=short)
