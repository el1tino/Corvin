"""The fallback forms: what to print and keep where it can be reached when
Corvin, or an authority's portal, cannot (brief, section 9, "Offline
fallback").

One file with the authority contacts from Settings and a blank copy of the
form for each report the entity may owe. The forms are the same templates
the drafts use and the deadlines are what the clocks say about themselves,
so paper and screen cannot drift apart. It holds nothing about any incident.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

from ..clocks import compute_dora_clock, compute_gdpr_clock, compute_nis2_clock
from ..clocks import dora as dora_clocks
from ..clocks import uk as uk_clocks
from ..clocks.utils import to_local
from ..drafting import dora_form
from ..drafting.export import PAGE_BREAK, export_to_docx, export_to_pdf
from ..drafting.generator import PLACEHOLDER_PATTERN, render_deterministic
from ..laws import UK_INCIDENT, country_of, law_name, provides_payment_services, regulators, report_kind
from ..models import CustomerConfig, User
from ..schemas.config import REGIMES
from . import applicability_service, dora_form_service, permissions, profile_service, uk_form_service
from .clock_service import FRAMEWORK_STAGES, STAGE_LABEL, UK_FINAL, UK_FIRST, UK_UPDATE
from .permissions import Action

GAP = "_" * 24
_WRITING_LINES = "\n".join(["_" * 80] * 4)

# The settings that name each authority and say how to reach it. Which
# regulators a UK firm has follows from its type.
AUTHORITIES = {
    "dora": ("dora_authority_name", "dora_authority_contact"),
    "nis2": ("nis2_csirt_or_authority_name", "nis2_csirt_or_authority_contact"),
    "gdpr": ("gdpr_supervisory_authority_name", "gdpr_supervisory_authority_contact"),
}

_DORA_CHANNELS = (
    " For DORA, Implementing Regulation (EU) 2025/302 (use of secure electronic channels) lets you report by "
    "other secure means agreed with the authority."
)
_DORA_ADVICE = (
    "- Weekends and bank holidays can move some DORA deadlines. Without Corvin to work that out, keep to the "
    "time on the form.",
    "- If a DORA report can't be sent in time, tell the authority before its time limit and say why "
    "(Delegated Regulation (EU) 2025/301, Article 5(3)).",
)


def _uk_bases(config: CustomerConfig) -> dict[str, str]:
    now = datetime.now(UTC)
    clock = uk_clocks.compute_uk_clock(
        now, now, payment_services=False, phased=True, is_working_day=lambda day: True
    )
    first = clock.deadlines[0].basis
    if provides_payment_services(profile_service.from_config(config)):
        first = f"{uk_clocks.first_report_for_payment_services(now).basis}. If they are not: {first}"
    limits = uk_clocks.limits_for(now)
    return {
        UK_FIRST: first,
        UK_UPDATE: (
            "as soon as practicable after a significant change, such as the incident being resolved "
            "(SUP 15.18.8R)"
        ),
        UK_FINAL: (
            f"{limits.final_working_days} working days after the day it was resolved (SUP 15.18.9R, "
            f"Regulatory Reporting 25.4). If that is impracticable, as soon as it can be, within "
            f"{limits.final_at_most_working_days} working days"
        ),
    }


def _bases(member_state: str) -> dict[str, str]:
    """What each report's deadline runs from, in the clocks' own words, as if
    every earlier report had been sent."""
    aware = datetime.now(UTC)
    sent = aware + timedelta(days=1)
    cap = dora_clocks.limits_for(aware, member_state).after_awareness_hours
    in_time = compute_dora_clock(aware, aware, sent, sent, member_state=member_state)
    late = compute_dora_clock(aware, aware + timedelta(hours=cap + 6), member_state=member_state)
    dora = [d.basis for d in in_time.deadlines]
    dora[0] = f"{dora[0]}, but no later than {cap} hours from awareness. Or: {late.deadlines[0].basis}"
    nis2 = compute_nis2_clock(aware, sent, detected_at=aware, member_state=member_state)
    bases = {
        "dora": dora,
        "nis2": [f"{d.basis}. {nis2.notice}" if nis2.notice else d.basis for d in nis2.deadlines],
        "gdpr": [d.basis for d in compute_gdpr_clock(aware, member_state=member_state).deadlines],
    }
    return {
        stage: basis
        for framework, stages in FRAMEWORK_STAGES.items()
        if framework in AUTHORITIES
        for stage, basis in zip(stages, bases[framework], strict=True)
    }


def _to_write_on(form: str) -> str:
    """A rendered template with its gaps turned into lines to write on."""
    lines = []
    for line in form.split("\n"):
        gaps = PLACEHOLDER_PATTERN.findall(line)
        what = [gap.removeprefix("[PLACEHOLDER: ").removesuffix("]") for gap in gaps]
        if gaps and line.strip() == gaps[0]:
            lines += [f"({what[0]})", _WRITING_LINES]
            continue
        for gap, wanted in zip(gaps, what, strict=True):
            line = line.replace(gap, f"{GAP} ({wanted})", 1)
        lines.append(re.sub(r"\)(?:%| hours| minutes)$", ")", line))
    return "\n".join(lines)


def _official_form(stage: str, config: CustomerConfig) -> str | None:
    if stage in dora_form.REPORTS:
        return dora_form_service.blank_text(config, stage)
    if stage in FRAMEWORK_STAGES[UK_INCIDENT]:
        return uk_form_service.blank_text(config, stage, short=_sends_short_report(config))
    return None


def _sends_short_report(config: CustomerConfig) -> bool:
    return report_kind(profile_service.from_config(config)) == "short"


def _blank_form(stage: str, config: CustomerConfig, basis: str) -> str:
    fields = (
        "entity_name",
        "member_state",
        "gdpr_dpo_contact",
        *(field for pair in AUTHORITIES.values() for field in pair),
    )
    form = render_deterministic(
        stage,
        {
            "customer": {field: getattr(config, field) for field in fields},
            "incident": {"id": GAP, "title": GAP, "description": ""},
            "facts": {},
            "timestamps": dict.fromkeys(
                (
                    "detected_at",
                    "awareness_at",
                    "classification_confirmed_at",
                    "classified_as_major_at",
                )
            ),
            "form": _official_form(stage, config),
            "uk": {
                "report": STAGE_LABEL[stage],
                "regulators": regulators(config.entity_type),
                "contact": config.uk_regulator_contact,
                "due": "as soon as practicable" if stage == UK_UPDATE else None,
            },
            "classification": {"explanations": [GAP * 3] * 3},
            "deadline_due_at": None,
            "deadline_basis": basis,
            # Nobody knows yet whether it will be late, so the paper asks.
            "gdpr": {
                "late": True,
                "late_heading": "Reasons for the Delay, If It Is Late",
                "high_risk": None,
                "previous_at": None,
                "to_follow": None,
            },
            "confirmed_by": None,
        },
    )
    # The closing note is about a draft made by Corvin; these are not.
    return _to_write_on(form.rpartition("\n---\n")[0]) + (
        f"\n## Sent\n- Date and time sent, with time zone: {GAP}\n- Sent by (name): {GAP}\n"
        f"- How (portal, email, phone): {GAP}\n- Reference or receipt from the authority: {GAP}\n"
    )


def pack_text(config: CustomerConfig, *, now: datetime) -> str:
    applies = applicability_service.for_config(config)
    regimes = [regime for regime in REGIMES if applies.applies(regime)]
    bases = _bases(config.member_state) | _uk_bases(config)
    missing = f"{GAP} (not set in Settings)"
    contacts = []
    for regime in regimes:
        if regime == UK_INCIDENT:
            authority, contact = regulators(config.entity_type), config.uk_regulator_contact
        else:
            authority, contact = (getattr(config, field) for field in AUTHORITIES[regime])
        contacts += [f"- **{law_name(regime)}:** {authority or missing}", f"- Contact: {contact or missing}"]
    eu = country_of(config.entity_type) is None
    made = to_local(now, config.default_timezone).strftime("%Y-%m-%d %H:%M %Z")
    cover = [
        f"# Fallback forms: {config.entity_name or 'incident reporting'}",
        f"Made {made}. Print this, keep it where you can reach it without the network, and make a new copy "
        "when a contact changes.",
        "",
        "## If Corvin or a portal is down",
        "- The deadlines keep running. Each form says what its deadline runs from.",
        "- Write down now: when the incident was detected, when you became aware of it and when you "
        "classified it, each with its time zone.",
        "- If the portal is down, phone the authority, ask which other secure way it accepts, and note who "
        f"said so and when.{_DORA_CHANNELS if eu else ''} It may ask you to send the report again through "
        "the portal later.",
        *(_DORA_ADVICE if eu else ()),
        "- Keep a copy of exactly what you sent, and any receipt.",
        "- When Corvin is back, enter the incident with the real times, make the draft, and record it as "
        "sent with the time and the receipt.",
        "",
        "## Who to report to",
        *contacts,
        "",
        "*Prepared by Corvin from the settings at the time above. It is decision support, not legal advice: "
        "check the forms against the authority's own template.*",
    ]
    stages = [stage for regime in regimes for stage in FRAMEWORK_STAGES[regime]]
    if _sends_short_report(config):  # once, so there is nothing to follow
        stages = [stage for stage in stages if stage not in (UK_UPDATE, UK_FINAL)]
    forms = [_blank_form(stage, config, bases[stage]) for stage in stages]
    return f"\n{PAGE_BREAK}\n".join(["\n".join(cover), *forms])


def export_pack(config: CustomerConfig, *, fmt: str, actor: User, now: datetime | None = None) -> bytes:
    """The pack as "pdf" or "docx"."""
    permissions.require(actor, Action.VIEW)
    render = {"pdf": export_to_pdf, "docx": export_to_docx}[fmt]
    return render(pack_text(config, now=now or datetime.now(UTC)), title="Corvin fallback forms")
