"""An official report form filled in for an incident: what the forms share.

What Corvin knows already is never asked again: the entity's own details come
from Settings, the rest from the facts and its own records. A person answers
what is left once, on the incident's form page, and every report picks the
answers up. They decide nothing: no classification and no deadline depends on
them. Each form says in a class of its own what it asks and where it finds
the rest (dora_form_service.py, uk_form_service.py, mas_form_service.py).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..drafting import form
from ..drafting.form import AnswerError, Entry, FormField
from ..models import ClassificationRun, CustomerConfig, Draft, Incident, User
from . import incident_lock, incident_service, permissions
from .permissions import Action


class FormNotNeeded(ValueError):
    """The incident owes no report on this form."""


class AnswersRefused(ValueError):
    """Answers that cannot go on the form: why, by field key."""

    def __init__(self, errors: dict[str, str]):
        self.errors = errors
        super().__init__(". ".join(errors.values()))


@dataclass(frozen=True)
class FormStatus:
    """The form for the report that is due, what that report lacks, and its
    newest draft if that is not sent and says something else than the form."""

    form: OfficialForm
    stage: str
    missing: list[Entry]
    outdated: Draft | None


class OfficialForm(ABC):
    name: str  # "DORA form"
    about: str  # what it is and where it comes from
    used_by: str  # the reports that take its answers: "every DORA report uses"
    # The page and API route, and the Incident column the answers are in.
    page: str
    column: str
    key_name = "key"  # what the API calls a field's key
    # What the page says of a part that the report that is due does not have.
    early = "Not part of the {report}. Answers given early wait for their own report."
    early_rest = "for a later report"
    asked: tuple[FormField, ...]
    stages: tuple[str, ...]  # the texts that are this form

    # --- what each form says for itself

    @abstractmethod
    def clean(self, key: str, value: Any, *, home: str) -> Any:
        """One answer as it is stored. Raises AnswerError."""

    @abstractmethod
    def defaults(self, incident: Incident) -> dict[str, Any]:
        """Answers Corvin can suggest. A person's own answer replaces them."""

    @abstractmethod
    def report_due(self, incident: Incident, run: ClassificationRun | None) -> str:
        """The report the form is being filled in for. Raises FormNotNeeded."""

    @abstractmethod
    def entries(
        self, incident: Incident, run: ClassificationRun, config: CustomerConfig, stage: str
    ) -> dict[str, Entry]:
        """Every field of the form as it stands for this incident."""

    def for_report(self, entries: Mapping[str, Entry], stage: str) -> list[Entry]:
        """The entries that belong in the report `stage`, in the form's order."""
        return [entry for entry in entries.values() if entry.due]

    def write(self, entries: list[Entry]) -> str:
        """A report as text."""
        return form.report(entries)

    def sections(self, entries: Mapping[str, Entry]) -> list[tuple[str, list[Entry]]]:
        """The form as its page shows it: each part with its fields."""
        found: dict[str, list[Entry]] = {}
        for entry in entries.values():
            found.setdefault(entry.field.part, []).append(entry)
        return list(found.items())

    def is_shown(self, entry: Entry) -> bool:
        """Whether the page asks for a field now. One that cannot apply is
        folded away."""
        return entry.needed is not False

    def choice_groups(self, field: FormField) -> list[tuple[str, list[tuple[str, str]]]]:
        """A field's choices as the page shows them: (heading, [(answer, label)])."""
        return [("", [(c, c) for c in field.choices])]

    def read_out(self, entry: Entry) -> str | None:
        """A value as the page shows it."""
        return entry.text

    # --- what they share

    def answers(self, incident: Incident) -> dict[str, Any]:
        """What people answered, by field key."""
        return getattr(incident, self.column) or {}

    def answers_for(self, incident: Incident) -> dict[str, Any]:
        """Each asked field with a person's answer, or the one Corvin suggests."""
        return {**self.defaults(incident), **self.answers(incident)}

    def missing(
        self, incident: Incident, run: ClassificationRun, config: CustomerConfig, stage: str
    ) -> list[Entry]:
        """What the report `stage` still lacks, in the form's order."""
        report = self.for_report(self.entries(incident, run, config, stage), stage)
        return [entry for entry in report if entry.missing]

    def report_text(
        self, incident: Incident, run: ClassificationRun, config: CustomerConfig, stage: str
    ) -> str:
        return self.write(self.for_report(self.entries(incident, run, config, stage), stage))

    def status(
        self, incident: Incident, run: ClassificationRun | None, config: CustomerConfig
    ) -> FormStatus | None:
        """None when the incident owes no report on this form."""
        try:
            stage = self.report_due(incident, run)
        except FormNotNeeded:
            return None
        assert run is not None  # no report is due without a decision
        drafts = [draft for draft in incident.drafts if draft.stage == stage]
        newest = max(drafts, key=lambda draft: draft.version, default=None)
        if newest is not None and (
            newest.lifecycle not in ("drafted", "approved")
            or set(self.report_text(incident, run, config, stage).splitlines())
            <= set(newest.content.splitlines())
        ):
            newest = None
        return FormStatus(self, stage, self.missing(incident, run, config, stage), newest)

    def version(self, incident: Incident) -> str:
        """What the page shows, to notice a change made meanwhile (`seen`)."""
        return incident_lock.version_of(self.answers(incident))

    def save(
        self,
        db: Session,
        incident: Incident,
        values: Mapping[str, Any],
        *,
        actor: User,
        home: str = "",
        seen: str | None = None,
        refused: Mapping[str, str] | None = None,
    ) -> list[str]:
        """Store the answers in `values`, by field key; None takes one away and
        a field left out keeps its answer. Returns the keys that changed.

        Raises AnswersRefused, changing nothing, when an answer cannot go on the
        form. `home` is the entity's own country, and `refused` what the caller
        could not even read, to be told with the rest."""
        permissions.require(actor, Action.EDIT_FACTS)
        incident_lock.hold_open(db, incident)
        self.report_due(incident, incident_service.latest_confirmed_run(incident))
        before = dict(self.answers(incident))
        after = dict(before)
        suggested = self.defaults(incident)
        errors = dict(refused or {})
        for key, value in values.items():
            try:
                answer = self.clean(key, value, home=home)
            except AnswerError as exc:
                errors[key] = str(exc)
                continue
            # Kept only when it says more than the incident itself does.
            if answer is None or answer == suggested.get(key):
                after.pop(key, None)
            else:
                after[key] = answer
        if errors:
            raise AnswersRefused(errors)
        changed = [f.key for f in self.asked if before.get(f.key) != after.get(f.key)]
        if not changed:
            return []
        if seen and seen != self.version(incident):
            raise incident_lock.ChangedMeanwhile(
                incident.id,
                f"Nothing saved: someone else filled in the {self.name} while you had the page open. Open "
                "the form again to see it as it is now. Your browser's Back button shows what you typed",
                at=self.page,
            )
        setattr(incident, self.column, {f.key: after[f.key] for f in self.asked if f.key in after})
        append_event(
            db,
            event_type=f"incident.{self.column}_saved",
            summary=(
                f"{actor.display_label()} filled in the {self.name}: "
                f"field{'' if len(changed) == 1 else 's'} {self.listed(changed)}"
            ),
            payload={"changes": {k: {"from": before.get(k), "to": after.get(k)} for k in changed}},
            incident_id=incident.id,
            actor_id=actor.id,
            actor_label=actor.display_label(),
        )
        db.commit()
        db.refresh(incident)
        return changed

    def listed(self, keys: list[str]) -> str:
        """Fields by name, for the audit trail."""
        return ", ".join(keys)
