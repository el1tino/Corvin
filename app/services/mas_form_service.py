"""Fills in MAS's Incident Reporting Template (app/drafting/mas_form.py) for
an incident.

The firm's own details come from Settings, the time of discovery is the one
the deadlines run from, and MAS was notified when it was phoned. What a
person answers is kept in `Incident.mas_form` by field key. What the forms
share is in official_form.py.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ..drafting import form, mas_form
from ..drafting.form import Entry, FormField
from ..drafting.generator import quoted
from ..laws import MAS_INCIDENT, PDPA
from ..models import ClassificationRun, CustomerConfig, Incident
from ..plain_text import one_line, readable
from . import clock_service, duty_service
from .clock_service import MAS_CALL, MAS_FINAL, MAS_INITIAL
from .individuals_service import LAWS
from .official_form import FormNotNeeded, OfficialForm

_IN_INITIAL = "optional in the initial report"
_OWN_FILE = "only for a cyber incident, and filled in on MAS's own file"
# A follow-up to another answer on the same page.
_FOLLOW = ("type_other", "triggers_other", "discovery_other", "third_party")


def _follows(field: FormField) -> bool:
    return field.key.rpartition(".")[2] in _FOLLOW


def _settings(config: CustomerConfig) -> dict[str, str]:
    return {
        "fi_name": config.entity_name,
        "fi_code": config.sg_fi_code,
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


def _from_records(incident: Incident) -> dict[str, tuple[str | None, str]]:
    called_at = clock_service.earliest_submission(incident, MAS_CALL)
    return {
        "incident_id": (incident.id, "Corvin"),
        "title": (one_line(incident.title), "Corvin"),
        "notified": (mas_form.time_text(called_at), "Phone call"),
        "discovered": (mas_form.time_text(clock_service.discovered(incident)[1]), "Corvin"),
    }


class MasForm(OfficialForm):
    name = "MAS form"
    about = (
        f"The fields of MAS's Incident Reporting Template, {mas_form.VERSION}, to copy into MAS's file and "
        "send through MAS-Tx."
    )
    used_by = "both reports use"
    page = "mas-form"
    column = "mas_form"
    early = (
        "The {report} can go without this part, but MAS encourages you to say what you know already. What "
        "you answer here goes into it."
    )
    early_rest = "optional in this report"
    asked = mas_form.ASKED
    stages = mas_form.REPORTS

    def clean(self, key: str, value: Any, *, home: str) -> Any:
        return mas_form.clean(key, value)

    def defaults(self, incident: Incident) -> dict[str, Any]:
        answers = self.answers(incident)
        over = mas_form.RESOLVED if "resolved" in answers else mas_form.OPEN
        found: dict[str, Any] = {
            "status": mas_form.CLOSED if "closed" in answers else over,
            # The form is only for an incident that the notice calls relevant.
            "triggers": [mas_form.RELEVANT],
        }
        if description := readable(incident.description).strip():
            found["description"] = description
        told_pdpc = clock_service.earliest_submission(incident, LAWS[PDPA].notification)
        if told_pdpc is not None:
            at = mas_form.time_text(told_pdpc)
            found["bodies"] = f"Personal Data Protection Commission (PDPC), {at}"
        return found

    def report_due(self, incident: Incident, run: ClassificationRun | None) -> str:
        """The initial report until it is sent, then the final one."""
        reports = duty_service.available_stages(incident, run).get(MAS_INCIDENT, [])
        if not reports:
            raise FormNotNeeded("The MAS form is for an incident that is confirmed as one to report to MAS")
        unsent = [stage for stage in reports if clock_service.earliest_submission(incident, stage) is None]
        return (unsent or reports[-1:])[0]

    def entries(
        self, incident: Incident, run: ClassificationRun, config: CustomerConfig, stage: str
    ) -> dict[str, Entry]:
        answers = self.answers_for(incident)
        known = {
            **{key: (value, "Settings") for key, value in _settings(config).items()},
            **_from_records(incident),
        }
        # One empty row follows those already in use.
        systems, next_system = form.rows_shown(answers, "system", mas_form.SYSTEMS)
        causes, next_cause = form.rows_shown(answers, "cause", mas_form.ROOT_CAUSES)
        shown = {f"system{n}" for n in (*systems, next_system)} | {f"cause{n}" for n in (*causes, next_cause)}
        empty = {f"system{next_system}" if systems else "", f"cause{next_cause}" if causes else ""}
        found: dict[str, Entry] = {}
        for field in mas_form.FIELDS:
            row = field.key.rpartition(".")[0]
            if row and row not in shown:
                continue
            text, source = known.get(field.key, (None, ""))
            if field.kind not in ("given", "portal"):
                text = mas_form.answer_text(field, answers.get(field.key))
            needed = _applies(field, answers, known)
            due, why = needed is not False, f"needed only if {field.only_if}"
            if row and row in empty:
                needed, due = None, False
            elif field.kind == "portal":
                needed, due, why = None, stage == MAS_FINAL, _OWN_FILE
            elif field.completes and stage == MAS_INITIAL:
                # Part B completes the initial report. What is known already goes in.
                due = needed is not False and text is not None
                needed, why = None if needed or _follows(field) else needed, _IN_INITIAL
            # Alert text and what people typed cannot start a section of their own.
            written = quoted(readable(text)) if text else None
            found[field.key] = Entry(field, written, needed, why, source, due=due)
        return found

    def is_shown(self, entry: Entry) -> bool:
        """A follow-up to another answer on the same page always is."""
        return super().is_shown(entry) or _follows(entry.field)

    def choice_groups(self, field: FormField) -> list[tuple[str, list[tuple[str, str]]]]:
        return mas_form.choice_groups(field)

    def listed(self, keys: list[str]) -> str:
        return "; ".join(mas_form.BY_KEY[key].label for key in keys)


def _applies(
    field: mas_form.MasField, answers: Mapping[str, Any], known: Mapping[str, tuple[str | None, str]]
) -> bool | None:
    """Whether the final report has to have a field. None when only a person
    can tell."""
    row, _, key = field.key.rpartition(".")
    if not field.only_if:
        return True
    if key in ("type_other", "triggers_other"):
        return mas_form.OTHERS in (answers.get(key.removesuffix("_other")) or [])
    if key == "discovery_other":
        return answers.get("discovery") == mas_form.OTHERS
    if key == "severity":
        kinds = answers.get("type")
        return None if kinds is None else bool({mas_form.OUTAGE, mas_form.CYBER} & set(kinds))
    if key in ("resolved", "closed"):
        over = (mas_form.CLOSED,) if key == "closed" else (mas_form.RESOLVED, mas_form.CLOSED)
        return answers["status"] in over or None
    if key == "notes":
        said = (answers.get(f"{row}.disruption"), answers.get(f"{row}.service_type"))
        return mas_form.OTHERS in said or None
    if key == "third_party":
        return answers.get(f"{row}.supply_chain")
    return True if known.get(key, (None, ""))[0] else None


FORM = MasForm()


def blank_text(config: CustomerConfig, stage: str) -> str:
    """The form on paper."""
    return mas_form.blank_lines(stage, {key: value for key, value in _settings(config).items() if value})
