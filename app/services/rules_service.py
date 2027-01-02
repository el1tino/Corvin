"""Which version of each law's rules governs an incident, and whether
Corvin's rules still match the law.

**Which version.** The organisation's own clock decides: the version in
force when it became aware of the incident or, where the country's NIS2 law
counts from detection, when it detected it. Not when someone happens to run
the rules, so an older incident keeps its rules however late it is
classified. The time limits follow the same moment
(app/clocks/start_dates.py). A law with a transition rule of its own would
need that rule written into its version; none of today's has one.

**Whether they match.** Corvin downloads no rules. A person compares them
with the law in force and says so on the Rules page, which the audit trail
records with the versions they looked at. After three months, or when the
rules in Corvin change, the check is due again: the dashboard says so to
those who can do it, and the reminder channels tell the team. Until an
update is in place, a person can post a warning, which every incident under
that law shows until someone removes it.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..clocks import dora, gdpr, mas, nis2, pdpa, uk
from ..clocks.start_dates import Version, in_force, legal_day
from ..clocks.utils import add_calendar_month, ensure_utc
from ..laws import MAS_INCIDENT, PDPA, UK_INCIDENT, law_name
from ..models import AuditEvent, ClassificationRun, CustomerConfig, Incident, User
from ..models.customer_config import SINGLETON_ID
from ..plain_text import one_line
from ..rules_engine import load_ruleset_versions
from ..rules_engine.models import RuleSet
from ..schemas.config import REGIMES
from . import (
    applicability_service,
    clock_service,
    duty_service,
    permissions,
    profile_service,
    uk_service,
)
from .permissions import Action

# Every version, those that have not started yet included.
RULESETS: dict[str, tuple[RuleSet, ...]] = load_ruleset_versions()


# --- the version for one incident ---------------------------------------------------


def _decided_at(framework: str, incident: Incident, member_state: str) -> datetime:
    if framework == MAS_INCIDENT:
        return clock_service.discovered(incident)[1]
    if framework == "nis2":
        moment = nis2.decided_at(member_state, incident.awareness_at, incident.detected_at)
    else:
        moment = incident.awareness_at or incident.detected_at
    return moment or incident.created_at or datetime.now(UTC)


def ruleset_for(framework: str, incident: Incident, member_state: str | None) -> RuleSet:
    country = member_state or ""
    return in_force(RULESETS[framework], legal_day(_decided_at(framework, incident, country), country))


def rulesets_for(incident: Incident, profile: dict[str, Any]) -> dict[str, RuleSet]:
    """The rules of the laws of the entity's own country, also of those that do
    not apply to it."""
    covers = profile_service.applicability(profile).covers
    found = {
        framework: ruleset_for(framework, incident, profile.get("member_state"))
        for framework in RULESETS
        if covers(framework)
    }
    if UK_INCIDENT in found:
        found[UK_INCIDENT] = uk_service.tailored(found[UK_INCIDENT], profile)
    return found


def not_started(incident: Incident, profile: dict[str, Any]) -> dict[str, str]:
    """The laws that start after this incident, each with its first day. Their
    rules can be tried on it, but other ones were in force."""
    country = profile.get("member_state") or ""
    applies = profile_service.applicability(profile).applies
    first = {law: min(v.applies_from for v in versions) for law, versions in RULESETS.items() if applies(law)}
    return {
        law: _date_text(day)
        for law, day in first.items()
        if day > legal_day(_decided_at(law, incident, country), country)
    }


def other_rules_govern(incident: Incident, run: ClassificationRun, member_state: str | None) -> bool:
    """True when the run used rules with another start date than those that
    govern the incident now, because its time was changed since. A run under
    a version that was only corrected later still stands."""
    for framework, number in run.ruleset_versions.items():
        used = [r for r in RULESETS.get(framework, ()) if r.version == number]
        if used and used[0].applies_from != ruleset_for(framework, incident, member_state).applies_from:
            return True
    return False


# --- the Rules page -----------------------------------------------------------------

CHECKED_EVENT = "rules.checked"
REMINDED_EVENT = "rules.check_reminded"
CHECK_AFTER_MONTHS = 3
MIN_WARNING, MAX_WARNING, MAX_NOTE = 10, 500, 500

# The acts themselves, by their permanent address (European Legislation Identifier).
_ELI = "https://data.europa.eu/eli/"
SOURCES: dict[str, list[tuple[str, str]]] = {
    "dora": [
        ("DORA, Regulation 2022/2554", f"{_ELI}reg/2022/2554/oj"),
        ("Classification, Delegated Regulation 2024/1772", f"{_ELI}reg_del/2024/1772/oj"),
        ("Time limits, Delegated Regulation 2025/301", f"{_ELI}reg_del/2025/301/oj"),
        ("Report forms, Implementing Regulation 2025/302", f"{_ELI}reg_impl/2025/302/oj"),
    ],
    "nis2": [("NIS2, Directive 2022/2555", f"{_ELI}dir/2022/2555/oj")],
    "gdpr": [("GDPR, Regulation 2016/679", f"{_ELI}reg/2016/679/oj")],
    UK_INCIDENT: [
        ("FCA, PS26/2 with the rules of SUP 15.18", "https://www.fca.org.uk/publication/policy/ps26-2.pdf"),
        ("FCA guidance, FG26/3", "https://www.fca.org.uk/publication/finalised-guidance/fg26-3.pdf"),
        (
            "PRA, PS7/26 with Regulatory Reporting 25 and SS1/26",
            "https://www.bankofengland.co.uk/prudential-regulation/publication/2026/march/"
            "operational-incident-and-third-party-reporting-policy-statement",
        ),
    ],
    MAS_INCIDENT: [
        *(
            (
                f"Notice {number} for {firms}",
                f"https://www.mas.gov.sg/regulation/notices/notice-{number.lower()}",
            )
            for number, firms in (
                ("FSM-N03", "insurers"),
                ("FSM-N05", "banks"),
                ("FSM-N13", "payment systems and digital payment tokens"),
                ("FSM-N21", "capital markets firms"),
            )
        ),
        (
            "Circular MAS/TCRS/2025/08",
            "https://www.mas.gov.sg/regulation/circulars/circular-on-financial-institution-incident-reporting",
        ),
    ],
    PDPA: [
        ("Personal Data Protection Act 2012, Part 6A", "https://sso.agc.gov.sg/Act/PDPA2012?ProvIds=P16A-"),
        (
            "Notification of Data Breaches Regulations 2021",
            "https://sso.agc.gov.sg/SL/PDPA2012-S64-2021",
        ),
        (
            "PDPC, Advisory Guidelines on Key Concepts",
            "https://www.pdpc.gov.sg/assets/34058be5-ae13-4c40-89e6-1c945d19f65c",
        ),
    ],
}
NATIONAL_NIS2_SOURCES = {
    "FI": ("Finland, Act 124/2025", "https://www.finlex.fi/fi/lainsaadanto/2025/124"),
}


class RulesPageError(ValueError):
    """Something in a check or a warning is missing or wrong."""


@dataclass(frozen=True)
class LawVersion:
    what: str
    law: str
    detail: str
    version: int
    applies_from: date
    state: str
    current: bool

    def key(self) -> dict[str, Any]:
        """What a check says it looked at."""
        return {
            "what": self.what,
            "law": self.law,
            "version": self.version,
            "applies_from": self.applies_from.isoformat(),
        }


@dataclass(frozen=True)
class Law:
    """One regime on the Rules page."""

    regime: str
    applies: bool
    versions: list[LawVersion]
    note: str | None
    checked_at: datetime | None
    checked_by: str | None
    check_note: str | None
    changed_since: bool
    due: bool
    warning: dict[str, str] | None
    sources: list[tuple[str, str]]

    @property
    def name(self) -> str:
        return law_name(self.regime)


def _date_text(day: date) -> str:
    return f"{day.day} {day:%B %Y}"


def _state(version: Version, versions: Sequence[Version], today: date) -> tuple[str, bool]:
    corrected = [v.version for v in versions if v.applies_from == version.applies_from]
    if version.version < max(corrected):
        return f"Corrected by version {max(corrected)}", False
    if version.applies_from > today:
        return f"Starts {_date_text(version.applies_from)}", False
    if in_force(versions, today) is version:
        return "In use", True
    return "For older incidents", False


def _versions(regime: str, member_state: str, today: date) -> list[LawVersion]:
    limits: Sequence[Any] = {
        "dora": dora.LIMITS,
        "nis2": nis2.limits_in(member_state),
        "gdpr": gdpr.LIMITS,
        UK_INCIDENT: uk.LIMITS,
        MAS_INCIDENT: mas.LIMITS,
        PDPA: pdpa.LIMITS,
    }[regime]
    rows = [
        LawVersion(
            "When to report", r.title, "", r.version, r.applies_from, *_state(r, RULESETS[regime], today)
        )
        for r in RULESETS[regime]
    ]
    rows += [
        LawVersion("Time limits", v.law, v.in_words, v.version, v.applies_from, *_state(v, limits, today))
        for v in limits
    ]
    rows += [
        LawVersion(
            rule.about,
            rule.law,
            rule.in_words,
            rule.version,
            rule.applies_from,
            *_state(rule, duty_service.versions_of(rule.stage), today),
        )
        for rule in duty_service.RULES
        if rule.regime == regime
    ]
    return rows


def _last(db: Session, event_type: str) -> list[AuditEvent]:
    """Every such event, newest first."""
    query = select(AuditEvent).where(AuditEvent.event_type == event_type).order_by(AuditEvent.seq.desc())
    return list(db.scalars(query))


def overview(db: Session, config: CustomerConfig | None, *, now: datetime | None = None) -> list[Law]:
    """What the Rules page shows, the laws that apply first."""
    now = now or datetime.now(UTC)
    member_state = (config.member_state if config else "").upper()
    today = legal_day(now, member_state)
    applicability = applicability_service.for_config(config)
    warnings = (config.rule_warnings if config else None) or {}
    checks: dict[str, AuditEvent] = {}
    for event in _last(db, CHECKED_EVENT):
        checks.setdefault(event.payload["regime"], event)
    first_used = db.scalar(select(AuditEvent.created_at).order_by(AuditEvent.seq).limit(1))

    laws: list[Law] = []
    for regime in REGIMES:
        if not applicability.covers(regime):
            continue
        versions = _versions(regime, member_state, today)
        check = checks.get(regime)
        checked_at = datetime.fromisoformat(check.payload["checked_at"]) if check else None
        changed = check is not None and check.payload["versions"] != [v.key() for v in versions]
        # Never checked: the three months count from Corvin's first use.
        since = checked_at or first_used
        late = since is not None and add_calendar_month(ensure_utc(since), CHECK_AFTER_MONTHS) <= now
        note = None
        if regime == "nis2" and member_state and not nis2.limits_in(member_state)[-1].code:
            note = (
                f"National law for {member_state} is not in Corvin, which follows the Directive's own text."
            )
        sources = list(SOURCES[regime])
        if regime == "nis2" and member_state in NATIONAL_NIS2_SOURCES:
            sources.append(NATIONAL_NIS2_SOURCES[member_state])
        applies = applicability.applies(regime)
        laws.append(
            Law(
                regime=regime,
                applies=applies,
                versions=versions,
                note=note,
                checked_at=checked_at,
                checked_by=check.actor_label if check else None,
                check_note=(check.payload["note"] or None) if check else None,
                changed_since=changed,
                due=applies and (changed or late),
                warning=warnings.get(regime),
                sources=sources,
            )
        )
    return sorted(laws, key=lambda law: not law.applies)


def due_checks(db: Session, config: CustomerConfig | None, *, now: datetime | None = None) -> list[Law]:
    return [law for law in overview(db, config, now=now) if law.due]


def _known(regime: str) -> str:
    if regime not in REGIMES:
        raise RulesPageError("Unknown law")
    return regime


def record_check(
    db: Session, regime: str, *, actor: User, note: str = "", now: datetime | None = None
) -> AuditEvent:
    """`actor` says Corvin's rules for a regime match the law in force."""
    permissions.require(actor, Action.CHECK_RULES)
    now = now or datetime.now(UTC)
    config = db.get(CustomerConfig, SINGLETON_ID)
    (law,) = [law for law in overview(db, config, now=now) if law.regime == _known(regime)]
    note = one_line(note)
    if len(note) > MAX_NOTE:
        raise RulesPageError(f"Keep the note under {MAX_NOTE} characters")
    event = append_event(
        db,
        event_type=CHECKED_EVENT,
        summary=f"{actor.display_label()} compared the {law.name} rules with the law in force: they match",
        payload={
            "regime": regime,
            "checked_at": now.isoformat(),
            "versions": [v.key() for v in law.versions],
            "note": note,
        },
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    return event


def last_reminded(db: Session) -> datetime | None:
    events = _last(db, REMINDED_EVENT)
    return datetime.fromisoformat(events[0].payload["reminded_at"]) if events else None


def record_reminder(db: Session, laws: Sequence[Law], channels: list[str], *, now: datetime) -> None:
    append_event(
        db,
        event_type=REMINDED_EVENT,
        summary=f"Reminded the team by {', '.join(channels)} to check the "
        f"{' and '.join(law.name for law in laws)} rules against the law",
        payload={
            "regimes": [law.regime for law in laws],
            "channels": channels,
            "reminded_at": now.isoformat(),
        },
    )
    db.commit()


# --- warnings -----------------------------------------------------------------------


def _locked_config(db: Session) -> CustomerConfig:
    config = db.get(CustomerConfig, SINGLETON_ID, with_for_update=True, populate_existing=True)
    if config is None:
        config = CustomerConfig(id=SINGLETON_ID, rule_warnings={})
        db.add(config)
    return config


def post_warning(db: Session, regime: str, text: str, *, actor: User) -> None:
    """Show `text` on every incident under `regime`, in place of an earlier
    warning about it."""
    permissions.require(actor, Action.CHECK_RULES)
    _known(regime)
    text = one_line(text)
    if not MIN_WARNING <= len(text) <= MAX_WARNING:
        raise RulesPageError(f"Write a warning of between {MIN_WARNING} and {MAX_WARNING} characters")
    config = _locked_config(db)
    before = (config.rule_warnings or {}).get(regime)
    config.rule_warnings = {
        **(config.rule_warnings or {}),
        regime: {
            "text": text,
            "posted_by": actor.display_label(),
            "posted_at": datetime.now(UTC).isoformat(),
        },
    }
    append_event(
        db,
        event_type="rules.warning_posted",
        summary=f"{actor.display_label()} posted a warning about the {law_name(regime)} rules: {text}",
        payload={"regime": regime, "text": text, "replaces": before["text"] if before else None},
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()


def remove_warning(db: Session, regime: str, *, actor: User) -> bool:
    """False if there was none, or someone else just removed it."""
    permissions.require(actor, Action.CHECK_RULES)
    _known(regime)
    config = _locked_config(db)
    warnings = dict(config.rule_warnings or {})
    removed = warnings.pop(regime, None)
    if removed is None:
        db.rollback()
        return False
    config.rule_warnings = warnings
    append_event(
        db,
        event_type="rules.warning_removed",
        summary=f"{actor.display_label()} removed the warning about the {law_name(regime)} rules",
        payload={"regime": regime, "text": removed["text"]},
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    return True


def warnings_for(db: Session, incident: Incident) -> list[dict[str, str]]:
    """The warnings about the laws that apply to an incident."""
    config = db.get(CustomerConfig, SINGLETON_ID)
    posted = (config.rule_warnings if config else None) or {}
    if not posted or incident.erased_at is not None:
        return []
    applicability = profile_service.applicability(profile_service.governing(db, incident))
    return [{"regime": r, **posted[r]} for r in REGIMES if r in posted and applicability.applies(r)]
