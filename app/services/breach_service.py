"""The breach register (GDPR Article 33(5)).

"The controller shall document any personal data breaches, comprising the
facts relating to the personal data breach, its effects and the remedial
action taken." Any, so also those that did not have to be reported. The
documentation "shall enable the supervisory authority to verify compliance",
so each entry also says what was decided, by whom, and when the authority
was told.

Nothing is stored for it: an entry is an incident where personal data was
involved and GDPR applies, read from the incident itself. The effects and
the remedial action are two of its facts (schemas/facts.py, TEXT_FACTS).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import or_, select
from sqlalchemy.orm import Session, selectinload

from ..audit.service import append_event
from ..clocks.utils import ensure_utc, to_local
from ..drafting.export import export_to_docx, export_to_pdf
from ..drafting.generator import quoted
from ..models import ClassificationRun, CustomerConfig, Incident, User
from ..plain_text import one_line, readable
from . import (
    clock_service,
    duty_service,
    incident_service,
    individuals_service,
    permissions,
    profile_service,
)
from .draft_service import sha256_hex
from .permissions import Action
from .review_service import value_text

BREACH_FACT = "personal_data_involved"
EFFECTS, ACTION = "gdpr_likely_consequences", "gdpr_measures_taken"
NOT_RECORDED = "Not recorded yet"

_DECISIONS = {"reportable": "Must be reported", "not_reportable": "No report needed"}


def _written(incident: Incident, name: str) -> str | None:
    """An alert taken in before these were facts may have sent anything
    under the same name."""
    value = incident.facts.get(name)
    return str(value) if value else None


@dataclass(frozen=True)
class Breach:
    incident: Incident
    decision: str
    decided_by: str | None
    decided_at: datetime | None
    must_report: bool
    due_at: datetime | None
    reported_at: datetime | None
    # Article 34: told, need not be told one by one, or still owed it.
    people_told_at: datetime | None
    not_told: str | None
    must_tell: bool

    @property
    def people(self) -> int | None:
        return self.incident.facts.get("data_subjects_affected_count")

    @property
    def effects(self) -> str | None:
        return _written(self.incident, EFFECTS)

    @property
    def action(self) -> str | None:
        return _written(self.incident, ACTION)

    @property
    def late(self) -> bool:
        return bool(self.reported_at and self.due_at and self.reported_at > self.due_at)


@dataclass(frozen=True)
class Register:
    breaches: list[Breach]
    # Nobody has said yet whether personal data was involved.
    unanswered: list[Incident]


def _applies(db: Session, incident: Incident) -> bool:
    return profile_service.applicability(profile_service.governing(db, incident)).applies("gdpr")


def _is_breach(incident: Incident, confirmed: ClassificationRun | None) -> bool:
    if incident.facts.get(BREACH_FACT) is True:
        return True
    # The facts now say otherwise, but the decision that found a breach
    # stands until its review is settled.
    return bool(incident.review_opened_at and confirmed and confirmed.facts_snapshot.get(BREACH_FACT))


def _not_told(incident: Incident, confirmed: ClassificationRun | None) -> str | None:
    """The condition, who agreed or settled it alone, and why it is met."""
    exemption = individuals_service.exemption(incident, confirmed)
    if exemption is None:
        return None
    who = ""
    if exemption.decided_by:
        who = f", agreed by {exemption.decided_by.display_label()}"
    elif exemption.emergency_by:
        who = (
            f", settled alone by {exemption.emergency_by.display_label()} and not checked by anyone else yet"
        )
    return f"{exemption.summary}{who}. {exemption.reason}".strip()


def _entry(incident: Incident, confirmed: ClassificationRun | None) -> Breach:
    result = (confirmed.results.get("gdpr") or {}).get("result") if confirmed else None
    clock = clock_service.compute_incident_clocks(incident, confirmed).get("gdpr")
    decided = confirmed if result in _DECISIONS else None
    decision = _DECISIONS.get(result or "", "Not decided yet")
    # A breach needs no report only when a risk is unlikely (Article 33(1)),
    # unless the decision is from before anyone knew it was one.
    if result == "not_reportable" and confirmed and confirmed.facts_snapshot.get(BREACH_FACT):
        decision += ": a risk to people is unlikely"
    return Breach(
        incident=incident,
        decision=decision,
        decided_by=decided.confirmed_by.display_label() if decided and decided.confirmed_by else None,
        decided_at=decided.confirmed_at if decided else None,
        must_report=result == "reportable",
        due_at=clock.deadlines[0].due_at if clock and clock.deadlines else None,
        reported_at=clock_service.earliest_submission(incident, duty_service.NOTIFICATION),
        people_told_at=duty_service.individuals_told(incident),
        not_told=_not_told(incident, confirmed),
        must_tell=any(d.stage == clock_service.INDIVIDUALS for d in duty_service.owed(incident, confirmed)),
    )


def register(db: Session) -> Register:
    """Every breach, the newest first, and the incidents that may be one."""
    involved = Incident.facts[BREACH_FACT].as_boolean()
    found = db.scalars(
        select(Incident)
        .where(or_(involved.is_(True), Incident.review_opened_at.is_not(None)))
        .options(
            selectinload(Incident.classification_runs),
            selectinload(Incident.drafts),
            selectinload(Incident.approvals),
        )
    )
    breaches = []
    for incident in found:
        confirmed = incident_service.latest_confirmed_run(incident)
        if _is_breach(incident, confirmed) and _applies(db, incident):
            breaches.append(_entry(incident, confirmed))
    breaches.sort(key=lambda b: ensure_utc(b.incident.awareness_at or b.incident.created_at), reverse=True)
    listed = {b.incident.id for b in breaches}
    open_question = db.scalars(
        select(Incident)
        .where(involved.is_(None), Incident.erased_at.is_(None))
        .order_by(Incident.created_at.desc())
    )
    unanswered = [i for i in open_question if i.id not in listed and _applies(db, i)]
    return Register(breaches, unanswered)


def unwritten(incident: Incident, profile: dict) -> list[str]:
    """What the register still needs in words about a breach."""
    if (
        incident.erased_at is not None
        or incident.facts.get(BREACH_FACT) is not True
        or not profile_service.applicability(profile).applies("gdpr")
    ):
        return []
    wanted = ((EFFECTS, "its effects on people"), (ACTION, "what was done about it"))
    return [words for name, words in wanted if not _written(incident, name)]


# --- the copy to take away -----------------------------------------------------------


def _paragraphs(incident: Incident, title: str, text: str | None) -> list[str]:
    if not text and incident.erased_at:
        text = "Erased with the incident's other personal text."
    return ["", f"**{title}**", quoted(readable(text)) if text else NOT_RECORDED + "."]


def _entry_text(number: int, breach: Breach, tz: str) -> list[str]:
    incident = breach.incident
    facts = incident.facts

    def when(moment: datetime | None) -> str:
        return to_local(moment, tz).strftime("%Y-%m-%d %H:%M %Z") if moment else "not recorded"

    decision = breach.decision
    if breach.decided_at:
        decision += f". Decided {when(breach.decided_at)}" + (
            f" by {breach.decided_by}" if breach.decided_by else ""
        )
    if incident.review_opened_at:
        decision += " (under review)"
    lines = [
        f"## {number}. {quoted(one_line(incident.title))}",
        f"- **Incident:** {incident.id}, {incident.status.value.replace('_', ' ')}",
        f"- **Detected:** {when(incident.detected_at)}",
        f"- **Became aware:** {when(incident.awareness_at)}",
        f"- **People affected:** {value_text(breach.people)}",
        f"- **Likely risk to people:** {value_text(facts.get('breach_likely_risk_to_individuals'))}",
        "- **Likely high risk to people:** "
        + value_text(facts.get("breach_likely_high_risk_to_individuals")),
        f"- **Decision:** {decision}",
    ]
    if breach.reported_at:
        late = f", after the deadline of {when(breach.due_at)}" if breach.late else ""
        lines.append(f"- **Reported to the authority:** {when(breach.reported_at)}{late}")
    elif breach.must_report:
        lines.append(f"- **Reported to the authority:** not yet, due {when(breach.due_at)}")
    if breach.people_told_at:
        lines.append(f"- **People affected told:** {when(breach.people_told_at)}")
    elif breach.must_tell:
        lines.append("- **People affected told:** not yet, and they must be, without undue delay")
    if breach.not_told:
        lines.append(f"- **People affected not told one by one:** {quoted(one_line(breach.not_told))}")
    if incident.root_cause:
        lines.append(f"- **Root cause:** {incident_service.ROOT_CAUSES[incident.root_cause]}")
    lines += _paragraphs(incident, "What happened", incident.description)
    lines += _paragraphs(incident, "Effects", breach.effects)
    lines += _paragraphs(incident, "Remedial action", breach.action)
    return [*lines, ""]


def register_text(found: Register, config: CustomerConfig, *, actor: User, now: datetime) -> str:
    made = to_local(now, config.default_timezone).strftime("%Y-%m-%d %H:%M %Z")
    lines = [
        f"# Personal data breach register: {config.entity_name or 'entity not named in Settings'}",
        f"Made {made} by {actor.display_label()}. Every personal data breach, reported or not, with its "
        "facts, its effects and the remedial action (GDPR Article 33(5)), the newest first.",
        "",
        f"- **Breaches:** {len(found.breaches)}",
    ]
    if found.unanswered:
        lines.append(
            "- **Incidents where nobody has said yet whether personal data was involved:** "
            f"{len(found.unanswered)}"
        )
    lines.append("")
    for number, breach in enumerate(found.breaches, start=1):
        lines += _entry_text(number, breach, config.default_timezone)
    return "\n".join(lines)


def export(
    db: Session, config: CustomerConfig, *, fmt: str, actor: User, now: datetime | None = None
) -> bytes:
    """The register as "pdf" or "docx". Who took a copy is on the record."""
    permissions.require(actor, Action.EXPORT_BREACHES)
    render = {"pdf": export_to_pdf, "docx": export_to_docx}[fmt]
    found = register(db)
    text = register_text(found, config, actor=actor, now=now or datetime.now(UTC))
    data = render(text, title="Personal data breach register")
    append_event(
        db,
        event_type="breaches.exported",
        summary=f"{actor.display_label()} exported the breach register as {fmt.upper()}",
        payload={"format": fmt, "breaches": len(found.breaches), "file_sha256": sha256_hex(data)},
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    return data
