"""What DORA asks for besides the three reports.

Four messages have no number of hours of their own, so the deadline clocks
do not know them:

- clients are told of a major incident that affects their financial
  interests (Regulation 2022/2554 Article 19(3));
- the authority is told when an incident reported as major never was one
  (Implementing Regulation 2025/302 Article 5);
- the intermediate report is sent again once regular activities are back
  (Delegated Regulation 2025/301 Article 5(1)(b));
- the authority is told when a report will be late (2025/301 Article 5(3)).

The first three are owed as soon as the incident's own records say so, and
keep it from being closed like an open deadline does. The last is only
offered: nobody but the entity knows that it can't send a report in time.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, datetime

from ..clocks.models import Deadline
from ..clocks.start_dates import in_force, legal_day
from ..models import ClassificationRun, Draft, Incident
from ..schemas.facts import CLIENTS_AFFECTED, RECOVERED_AT, stored_time
from . import approval_service, clock_service
from .clock_service import CLIENT_NOTICE, DELAY_NOTICE, FRAMEWORK_STAGES, STAGE_LABEL, WITHDRAWAL

INTERMEDIATE = "dora_intermediate"
# What an intermediate report says until regular activities are back. A sent
# report that still says it did not tell the authority about the recovery.
NOT_RECOVERED = "not yet when this report was written"


@dataclass(frozen=True)
class NoticeRule:
    """One of the four, with the law it comes from. A change in the law is a
    new entry with its own start date, as for the time limits."""

    version: int
    applies_from: date
    stage: str
    law: str
    in_words: str


RULES = (
    NoticeRule(
        1,
        date(2025, 1, 17),
        CLIENT_NOTICE,
        "Regulation 2022/2554, Article 19(3)",
        "Clients are told, without undue delay, of a major incident that affects their financial interests",
    ),
    NoticeRule(
        1,
        date(2025, 3, 12),
        INTERMEDIATE,
        "Delegated Regulation 2025/301, Article 5(1)(b)",
        "The intermediate report is updated, without undue delay, once regular activities are back",
    ),
    NoticeRule(
        1,
        date(2025, 3, 12),
        DELAY_NOTICE,
        "Delegated Regulation 2025/301, Article 5(3)",
        "The authority is told of a late report, and why, before its time limit",
    ),
    NoticeRule(
        1,
        date(2025, 3, 12),
        WITHDRAWAL,
        "Implementing Regulation 2025/302, Article 5",
        "The authority is told when an incident reported as major never met the criteria",
    ),
)


@dataclass(frozen=True)
class Duty:
    """Something still owed. `stage` is the text that settles it; without
    one, a question has to be answered first (`section` says where)."""

    what: str
    why: str
    stage: str | None = None
    section: str = "drafts"


def versions_of(stage: str) -> Sequence[NoticeRule]:
    return [rule for rule in RULES if rule.stage == stage]


def rule_for(stage: str, incident: Incident) -> NoticeRule:
    """The version in force when the organisation became aware."""
    country = (incident.regulatory_profile or {}).get("member_state")
    day = legal_day(incident.awareness_at or incident.created_at, country)
    return in_force(versions_of(stage), day)


def _delivered(incident: Incident, *stages: str) -> list[Draft]:
    """Sent, not disputed by a second person and not rejected by the
    authority, earliest first."""
    found = [
        d
        for d in incident.drafts
        if d.stage.value in stages and clock_service.stands(incident, d) and not clock_service.answered_no(d)
    ]
    return sorted(found, key=_sent_at)


def _sent_at(draft: Draft) -> datetime:
    assert draft.submitted_at is not None  # only sent drafts are asked
    return draft.submitted_at


def _dora_result(run: ClassificationRun | None) -> str | None:
    return (run.results.get("dora") or {}).get("result") if run else None


def _clients_untold(incident: Incident) -> bool:
    return incident.facts.get(CLIENTS_AFFECTED) is True and not _delivered(incident, CLIENT_NOTICE)


def _still_reported_as_major(incident: Incident) -> bool:
    """The last thing the authority heard under DORA is a report."""
    reports = [
        d
        for d in incident.drafts
        if d.stage.value in FRAMEWORK_STAGES["dora"] and clock_service.stands(incident, d)
    ]
    withdrawn = _delivered(incident, WITHDRAWAL)
    return bool(reports) and not (withdrawn and _sent_at(withdrawn[-1]) >= max(map(_sent_at, reports)))


def _recovery_untold(incident: Incident) -> bool:
    recovered = stored_time(incident.facts.get(RECOVERED_AT))
    sent = _delivered(incident, INTERMEDIATE)
    if recovered is None or not sent or _delivered(incident, "dora_final"):
        return False
    return _sent_at(sent[-1]) < recovered or NOT_RECOVERED in sent[-1].content


def owed(incident: Incident, run: ClassificationRun | None) -> list[Duty]:
    """What is owed now under the confirmed decision `run`."""
    result = _dora_result(run)
    if result == "not_reportable":
        waiting = "dora" in approval_service.contested_regimes(incident)
        if waiting or not _still_reported_as_major(incident):
            return []
        return [
            Duty(
                "Tell the authority that this incident is not major after all",
                "It was reported as major. If it never met the criteria, the authority must be told, and why "
                f"({rule_for(WITHDRAWAL, incident).law}). If it did meet them for a while, it stays major: "
                "correct the facts instead",
                WITHDRAWAL,
            )
        ]
    if result != "reportable":
        return []
    found = []
    if _clients_untold(incident):
        found.append(
            Duty(
                "Tell the clients whose financial interests are affected",
                f"Without undue delay ({rule_for(CLIENT_NOTICE, incident).law})",
                CLIENT_NOTICE,
            )
        )
    if _recovery_untold(incident):
        found.append(
            Duty(
                "Send an updated intermediate report: regular activities are back",
                f"Without undue delay ({rule_for(INTERMEDIATE, incident).law})",
                INTERMEDIATE,
            )
        )
    if incident.facts.get(CLIENTS_AFFECTED) is None and incident.erased_at is None:
        found.append(
            Duty(
                "Say whether clients' financial interests are affected",
                f"If they are, the clients must be told ({rule_for(CLIENT_NOTICE, incident).law})",
                section="facts",
            )
        )
    return found


# --- a report that will be late ------------------------------------------------------


def report_to_delay(incident: Incident, run: ClassificationRun | None) -> Deadline | None:
    """The next DORA report nobody has sent yet: the one a delay notice is
    about. None when all were sent, or none is due."""
    clock = clock_service.compute_incident_clocks(incident, run).get("dora")
    for deadline, stage in zip(clock.deadlines if clock else [], FRAMEWORK_STAGES["dora"], strict=False):
        if clock_service.earliest_submission(incident, stage) is None:
            return deadline
    return None


def delays_told(incident: Incident) -> dict[str, datetime]:
    """When the authority was first told that a report would be late, by the
    report's label. A notice is about the report that was next when it went."""
    told: dict[str, datetime] = {}
    for notice in _delivered(incident, DELAY_NOTICE):
        for stage in FRAMEWORK_STAGES["dora"]:
            sent = clock_service.earliest_submission(incident, stage)
            if sent is None or sent > _sent_at(notice):
                told.setdefault(STAGE_LABEL[stage], _sent_at(notice))
                break
    return told


# --- what can be drafted -------------------------------------------------------------


def available_stages(incident: Incident, run: ClassificationRun | None) -> dict[str, list[str]]:
    """The texts that make sense for the incident now, by regime."""
    results = run.results if run else {}
    found = {
        fw: list(s) for fw, s in FRAMEWORK_STAGES.items() if results.get(fw, {}).get("result") == "reportable"
    }
    if "dora" in found:
        if incident.facts.get(CLIENTS_AFFECTED) is True:
            found["dora"].append(CLIENT_NOTICE)
        late = report_to_delay(incident, run)
        if late is not None and late.label not in delays_told(incident):
            found["dora"].append(DELAY_NOTICE)
    elif any(duty.stage == WITHDRAWAL for duty in owed(incident, run)):
        found = {"dora": [WITHDRAWAL], **found}
    return found
