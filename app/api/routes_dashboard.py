"""Server-rendered dashboard: the human-facing half of the MVP.

Deliberately thin: every handler delegates to the same service layer
(app.services.*) the JSON API uses, so the webhook path and a human
clicking through the UI produce identical audit events and behavior.
"""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.datastructures import FormData
from starlette.datastructures import UploadFile as StarletteUploadFile

from .. import laws, page_messages
from ..audit import records
from ..auth.deps import page_permission, resolve_user
from ..auth.security import SESSION_COOKIE, issue_token, set_session_cookie
from ..auth.throttle import SignInThrottled, sign_in
from ..clocks.start_dates import legal_day
from ..clocks.utils import to_local
from ..config import get_settings, parse_reminder_stages
from ..database import get_db
from ..drafting import dora_form, uk_form
from ..drafting.generator import DETERMINISTIC_MODEL_LABEL
from ..laws import UK_INCIDENT, law_name
from ..models import (
    Approval,
    CustomerConfig,
    Draft,
    DraftStatus,
    Incident,
    IncidentSource,
    IncidentStatus,
    User,
)
from ..models.audit_event import AuditEvent
from ..notifications import build_notifiers
from ..page_messages import redirect
from ..plain_text import sentence_case
from ..schemas.config import ENTITY_TYPES, MAX_RETENTION_DAYS, RETENTION_TYPES, CustomerConfigIn
from ..schemas.facts import (
    FACT_FIELDS,
    TEXT_FACTS,
    TIME_FACTS,
    IncidentFacts,
    deciding_facts,
    stored_time,
)
from ..services import (
    applicability_service,
    approval_service,
    breach_service,
    clock_service,
    dashboard_service,
    deadline_service,
    dora_form_service,
    draft_service,
    duty_service,
    erasure_service,
    fallback_service,
    incident_lock,
    incident_service,
    individuals_service,
    lease_service,
    mas_call_service,
    next_step_service,
    permissions,
    post_incident_service,
    profile_service,
    reminder_service,
    repeat_service,
    review_service,
    rules_service,
    timeline_service,
)
from ..services.config_service import ConfigValidationError, settings_checks, update_customer_config
from ..services.permissions import Action
from ..services.report_forms import FORMS
from ..services.user_service import end_sessions
from . import form_times, incident_view
from .deps import get_customer_config
from .forms import page_number, posted_form, text

router = APIRouter(tags=["dashboard"])
templates = Jinja2Templates(directory="app/templates")


def _localtime(dt: datetime | None, tz_name: str, fmt: str = "%Y-%m-%d %H:%M %Z") -> str:
    """Timestamps are stored in UTC and displayed in the customer's configured timezone."""
    if dt is None:
        return "not recorded"
    return to_local(dt, tz_name).strftime(fmt)


def _draft_name(draft: Draft) -> str:
    """'DORA initial notification, version 2'."""
    label = clock_service.STAGE_LABEL[draft.stage.value].lower()
    return f"{law_name(draft.framework)} {label}, version {draft.version}"


templates.env.filters["localtime"] = _localtime
templates.env.filters["from_iso"] = datetime.fromisoformat
templates.env.filters["in_box"] = form_times.in_box
templates.env.filters["stored_time"] = stored_time
templates.env.filters["law"] = law_name
templates.env.filters["sentence_case"] = sentence_case
templates.env.filters["explained"] = incident_view.explained
templates.env.filters["placeholder_name"] = next_step_service.placeholder_name
templates.env.globals["stage_labels"] = clock_service.STAGE_LABEL
templates.env.globals["template_model"] = DETERMINISTIC_MODEL_LABEL
templates.env.globals["draft_name"] = _draft_name
templates.env.globals["relative_due"] = dashboard_service.relative_due
templates.env.globals["provisional_due"] = dashboard_service.provisional_due


def dashboard_url(view: str = dashboard_service.DEFAULT_VIEW, q: str = "", page: int = 1) -> str:
    """A dashboard link that keeps the search; defaults are left out."""
    params = {
        "view": view if view != dashboard_service.DEFAULT_VIEW else None,
        "q": q or None,
        "page": page if page > 1 else None,
    }
    query = urlencode({k: v for k, v in params.items() if v is not None})
    return f"/dashboard?{query}" if query else "/dashboard"


templates.env.globals["dashboard_url"] = dashboard_url
templates.env.globals["facts_version"] = incident_service.facts_version
templates.env.globals["page_message"] = page_messages.shown
templates.env.globals["version_of"] = incident_lock.version_of

_BOOL_FACTS = {
    name for name, field in IncidentFacts.model_fields.items() if field.annotation == (bool | None)
}
# For _check.html, on the incident and settings pages (brief item C6).
templates.env.globals["check_status_text"] = approval_service.STATUS_TEXT
templates.env.globals["check_label"] = approval_service.label
templates.env.globals["min_reason_length"] = approval_service.MIN_REASON_LENGTH
templates.env.globals["held_kinds"] = approval_service.HELD_KINDS
templates.env.globals["erasure_kinds"] = approval_service.ERASURE_KINDS


def _check_items(user: User, checks) -> list[dict[str, Any]]:
    """Second-person checks with what this person may do with each."""
    return [
        {
            "check": check,
            "state": approval_service.status_key(check),
            "refusal": approval_service.why_not(user, check),
            "may_settle_alone": approval_service.may_settle_alone(user, check),
        }
        for check in checks
    ]


def _render(request: Request, name: str, user: User | None, config: CustomerConfig, **ctx: Any):
    return templates.TemplateResponse(
        request,
        name,
        {
            "user": user,
            "tz": config.default_timezone,
            "entity_name": config.entity_name,
            # can('record_submission'): the same policy the routes enforce, so a
            # page never offers a button its user would be refused.
            "can": lambda action: user is not None and permissions.allowed(user, Action(action)),
            # The law on personal data breaches the organisation is under, if any.
            "breach_law": breach_service.regime_in(applicability_service.for_config(config)),
            **ctx,
        },
    )


def _facts_from_form(form) -> dict:
    facts: dict = {}
    for field in IncidentFacts.model_fields:
        if field in _BOOL_FACTS:
            # Unknown / Yes / No. Anything but an explicit answer stays
            # missing, so the engine can ask for it rather than assume "No".
            answer = form.get(field)
            if answer in ("yes", "on", "true"):
                facts[field] = True
            elif answer in ("no", "false"):
                facts[field] = False
            continue
        raw = form.get(field)
        if raw in (None, ""):
            continue
        if field in TEXT_FACTS + TIME_FACTS:
            facts[field] = raw
            continue
        try:
            facts[field] = float(raw) if "." in raw else int(raw)
        except ValueError:
            facts[field] = raw
    return facts


class FactsFormError(ValueError):
    """A fact on a form failed validation; the message names it."""


def _validated_facts(form, stored: dict | None = None) -> dict:
    """`stored`: the facts the form was filled with, whose times come back
    without their seconds (form_times)."""
    facts = _facts_from_form(form)
    for name in TIME_FACTS:
        if name in facts:
            facts[name] = form_times.read(form, name, current=stored_time((stored or {}).get(name)))
    try:
        return IncidentFacts(**facts).to_engine_dict()
    except ValidationError as exc:
        err = exc.errors()[0]
        field = ".".join(str(part) for part in err["loc"]) or "facts"
        raise FactsFormError(f"{field}: {err['msg'].removeprefix('Value error, ')}") from None


def _incident_or_redirect(db: Session, incident_id: str) -> Incident | RedirectResponse:
    incident = db.get(Incident, incident_id)
    return incident if incident is not None else redirect("/dashboard", err="Incident not found")


# --- auth -----------------------------------------------------------------


def _local_page(target: str) -> str:
    """`target` when it is a page of this Corvin, else the dashboard: a login
    link must not send anyone to another site."""
    ok = re.fullmatch(r"/(?![/\\])[^\\\s\x00-\x1f]*", target)
    return target if ok else "/dashboard"


@router.get("/login")
def login_page(request: Request, next: str = "", config: CustomerConfig = Depends(get_customer_config)):
    return _render(request, "login.html", None, config, next=_local_page(next) if next else "")


@router.post("/login")
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    next: str = Form(""),
    db: Session = Depends(get_db),
):
    login = f"/login?{urlencode({'next': _local_page(next)})}" if next else "/login"
    try:
        user = sign_in(db, username, password, request.client.host if request.client else None)
    except SignInThrottled as exc:
        return redirect(login, err=str(exc))
    if user is None:
        return redirect(login, err="Incorrect email or password")
    response = redirect("/account" if user.must_change_password else _local_page(next or "/dashboard"))
    set_session_cookie(response, issue_token(user))
    return response


@router.post("/logout")
def logout_submit(request: Request, db: Session = Depends(get_db)):
    # Ends every session of this user, not just this browser's cookie: a
    # copied token must not outlive the logout.
    user = resolve_user(db, request.cookies.get(SESSION_COOKIE))
    if user is not None:
        end_sessions(db, user)
        db.commit()
    response = redirect("/login")
    response.delete_cookie(SESSION_COOKIE)
    return response


@router.get("/")
def index():
    return redirect("/dashboard")


# --- dashboard --------------------------------------------------------------


@router.get("/dashboard")
def dashboard(
    request: Request,
    view: str = dashboard_service.DEFAULT_VIEW,
    q: str = "",
    page: str = "1",
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.VIEW)),
    config: CustomerConfig = Depends(get_customer_config),
):
    if view not in dashboard_service.VIEWS:
        view = dashboard_service.DEFAULT_VIEW
    q = q.strip()[: dashboard_service.MAX_QUERY_LENGTH]
    now = datetime.now(UTC)
    data = dashboard_service.load_dashboard(
        db,
        view=view,
        query=q,
        page=page_number(page),
        now=now,
    )
    return _render(
        request,
        "dashboard.html",
        user,
        config,
        rows=data.page.rows,
        page=data.page,
        summary=data.summary,
        view=view,
        views=dashboard_service.VIEWS,
        q=q,
        has_any=data.has_any,
        now=now,
        held_settings=(len(settings_checks(db)) if permissions.allowed(user, Action.CHANGE_SETTINGS) else 0),
        reminder_health=reminder_service.health(db, get_settings(), now=now),
        repeats=_repeats(db, config),
        rules_due=(
            rules_service.due_checks(db, config, now=now)
            if permissions.allowed(user, Action.CHECK_RULES)
            else []
        ),
    )


def _repeats(db: Session, config: CustomerConfig) -> dict[str, Any] | None:
    """What the last check for DORA repeat incidents found; None where the
    check does not apply."""
    if not repeat_service.applies(config):
        return None
    last = repeat_service.last_check(db)
    found = last.payload if last else {}
    wanted = {i for group in found.get("undecided", []) for i in group["incidents"]}
    titles = {i.id: i for i in db.scalars(select(Incident).where(Incident.id.in_(wanted)))} if wanted else {}
    return {
        "checked_at": last.created_at if last else None,
        "compared": found.get("compared", 0),
        "proposed": found.get("proposed", []),
        "undecided": [
            {
                "cause": incident_service.ROOT_CAUSES.get(group["root_cause"], group["root_cause"]),
                "incidents": [titles[i] for i in group["incidents"] if i in titles],
                "missing": [
                    next_step_service.fact_label(n) for n in next_step_service.in_form_order(group["missing"])
                ],
            }
            for group in found.get("undecided", [])
        ],
    }


# --- settings (admin) --------------------------------------------------------

REPORT_FORM = "Report form"
BREACHES = "GDPR supervisory authority"
_CONTACT_HINT = "Best a phone number: it is printed on the fallback forms."
SETTINGS_SECTIONS = [
    (
        "Organisation",
        [
            ("entity_name", "Legal entity name", "Appears on every notification draft."),
            ("member_state", "Country", "Two-letter ISO code, e.g. NL. The United Kingdom is GB."),
            (
                "default_timezone",
                "Display timezone",
                "IANA name, e.g. Europe/Amsterdam. Storage is always UTC.",
            ),
        ],
    ),
    (
        "DORA competent authority",
        [
            ("dora_authority_name", "Name", ""),
            ("dora_authority_contact", "Contact", _CONTACT_HINT),
        ],
    ),
    (
        "The FCA and the PRA",
        [
            (
                "uk_regulator_contact",
                "Contact",
                "Your supervisor, or the contact centre if you have none. " + _CONTACT_HINT,
            ),
        ],
    ),
    (
        "MAS",
        [
            (
                "sg_review_officer",
                "Your review officer",
                "Name, phone and email. Who you call in office hours.",
            ),
        ],
    ),
    (
        REPORT_FORM,
        [
            ("sg_fi_code", "FI code", "MAS gave it to you for MAS-Tx. The form can't be sent without it."),
            ("uk_frn", "Firm Reference Number (FRN)", "6 or 7 digits."),
            ("dora_lei", "LEI code of this entity", "20 letters and digits."),
            (
                "dora_form_entity_type",
                "Type of entity on the form",
                "Needed only if the entity type above does not say it.",
            ),
            ("dora_contact_name", "First contact person", "Who the authority asks about a report."),
            ("dora_contact_email", "Their email", ""),
            ("dora_contact_phone", "Their telephone", "With the country code, e.g. +358 9 123 4567."),
            ("uk_contact_role", "Their job role", ""),
            ("uk_contact_department", "Their department", ""),
            ("dora_second_contact_name", "Second contact person or team", ""),
            ("dora_second_contact_email", "Their email", ""),
            ("dora_second_contact_phone", "Their telephone", ""),
            ("uk_second_contact_role", "Their job role", ""),
            ("uk_second_contact_department", "Their department", ""),
            ("dora_parent_name", "Ultimate parent company", "Only if this entity belongs to a group."),
            ("dora_parent_lei", "LEI code of the parent", ""),
            ("uk_parent_frn", "FRN of the parent", "Only if it has one."),
        ],
    ),
    (
        "NIS2 CSIRT or competent authority",
        [
            ("nis2_csirt_or_authority_name", "Name", ""),
            ("nis2_csirt_or_authority_contact", "Contact", _CONTACT_HINT),
        ],
    ),
    (
        BREACHES,
        [
            ("gdpr_supervisory_authority_name", "Name", ""),
            ("gdpr_supervisory_authority_contact", "Contact", _CONTACT_HINT),
            (
                "gdpr_dpo_contact",
                "Your data protection officer",
                "Name and contact details. Goes on every breach notice.",
            ),
        ],
    ),
]
_SETTINGS_FIELDS = [field for _, fields in SETTINGS_SECTIONS for field, _, _ in fields]
_REGIME_LABELS = {regime: law_name(regime) for regime in laws.EU_LAWS}
# Per authority: may a report go without a reference or receipt (brief item H1)?
REFERENCE_FLAGS = {
    f"{regime}_reference_optional": f"The {law_name(regime)} authority does"
    for regime in ("dora", "nis2", "gdpr")
} | {
    f"{UK_INCIDENT}_reference_optional": "The FCA and the PRA do",
    f"{laws.MAS_INCIDENT}_reference_optional": "MAS does",
    f"{laws.PDPA}_reference_optional": "The PDPC does",
}
# The style of the parts and fields that not everyone sees (style.css): only
# an EU entity, only the firms of one country, or everyone but one of them.
SHOWN_ONLY = {
    **dict.fromkeys(
        (
            "DORA competent authority",
            "NIS2 CSIRT or competent authority",
            "dora_form_entity_type",
            "dora_parent_lei",
            "dora_reference_optional",
            "nis2_reference_optional",
        ),
        "eu-only",
    ),
    **{
        field: f"{country.key}-only"
        for country in laws.COUNTRIES
        for field in _SETTINGS_FIELDS
        if field.startswith(f"{country.key}_")
    },
    **dict.fromkeys(("The FCA and the PRA", f"{UK_INCIDENT}_reference_optional"), "uk-only"),
    **dict.fromkeys(
        ("MAS", f"{laws.MAS_INCIDENT}_reference_optional", f"{laws.PDPA}_reference_optional"), "sg-only"
    ),
    **dict.fromkeys(
        (
            "gdpr_supervisory_authority_name",
            "gdpr_supervisory_authority_contact",
            "gdpr_reference_optional",
            "dora_lei",
            "dora_parent_name",
        ),
        "not-sg",
    ),
    # Asked by the UK's form and by MAS's.
    **dict.fromkeys(
        (
            "uk_contact_role",
            "uk_contact_department",
            "uk_second_contact_role",
            "uk_second_contact_department",
        ),
        "not-eu",
    ),
}


def _settings_values(config: CustomerConfig) -> dict[str, Any]:
    values: dict[str, Any] = {field: getattr(config, field) for field in _SETTINGS_FIELDS}
    values["entity_type"] = config.entity_type or ""
    values["regimes"] = list(config.regimes or [])
    values["nis2_override_reason"] = config.nis2_override_reason or ""
    values["nis2_identified_entity"] = bool(config.nis2_identified_entity)
    values["nis2_trust_services"] = bool(config.nis2_trust_services)
    values["repeats_exempt"] = bool(config.repeats_exempt)
    for field in laws.PROFILE_FIELDS:
        values[field] = bool(getattr(config, field))
    for field in REFERENCE_FLAGS:
        values[field] = bool(getattr(config, field))
    values["retention_days"] = dict(config.retention_days or {})
    return values


def _render_settings(request, db, user, config, values, errors, status_code=200):
    settings = get_settings()
    response = _render(
        request,
        "settings.html",
        user,
        config,
        checks=_check_items(user, settings_checks(db)),
        # The reason field matters only once applicability is set up.
        applicability_configured=applicability_service.for_config(config).configured,
        sections=SETTINGS_SECTIONS,
        form_entity_types=dora_form.ENTITY_TYPES,
        values=values,
        errors=errors,
        entity_types=ENTITY_TYPES,
        countries=laws.COUNTRIES,
        shown_only=SHOWN_ONLY,
        report_form=REPORT_FORM,
        breaches=BREACHES,
        regime_labels=list(_REGIME_LABELS.items()),
        reference_flags=REFERENCE_FLAGS,
        retention_types=RETENTION_TYPES,
        max_retention_days=MAX_RETENTION_DAYS,
        # Judged on the form's values, so a re-rendered form stays consistent.
        applicability=applicability_service.assess(
            values["entity_type"], values["regimes"], values["nis2_override_reason"]
        ),
        reminders={
            "channels": [n.name for n in build_notifiers(settings)],
            "stages": reminder_service.describe_stages(parse_reminder_stages(settings.reminder_stages)),
            "signoff_lead_minutes": settings.reminder_signoff_lead_minutes,
            "include_title": settings.reminder_include_title,
            "scheduled": settings.reminder_interval_seconds > 0,
            "max_attempts": settings.reminder_max_attempts,
            "escalation": {
                contact: (minutes, channels)
                for contact, minutes, channels in reminder_service.escalation_steps(settings)
            },
            "heartbeat": bool(settings.reminder_heartbeat_url),
            "last_completed_at": lease_service.last_completed(db, lease_service.REMINDERS),
        },
    )
    response.status_code = status_code
    return response


@router.get("/settings")
def settings_page(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.CHANGE_SETTINGS)),
    config: CustomerConfig = Depends(get_customer_config),
):
    return _render_settings(request, db, user, config, _settings_values(config), errors={})


@router.post("/settings")
def settings_submit(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.CHANGE_SETTINGS)),
    config: CustomerConfig = Depends(get_customer_config),
    form: FormData = Depends(posted_form),
):
    values: dict[str, Any] = {field: text(form, field).strip() for field in _SETTINGS_FIELDS}
    values["entity_type"] = text(form, "entity_type").strip()
    values["regimes"] = form.getlist("regimes")
    values["nis2_override_reason"] = text(form, "nis2_override_reason").strip()
    # An unticked checkbox is simply absent from the form.
    values["nis2_identified_entity"] = form.get("nis2_identified_entity") == "true"
    values["nis2_trust_services"] = form.get("nis2_trust_services") == "true"
    values["repeats_exempt"] = form.get("repeats_exempt") == "true"
    for field in laws.PROFILE_FIELDS:
        values[field] = form.get(field) == "true"
    if laws.country_of(values["entity_type"]):
        # The boxes for EU law are out of sight then, and may still be ticked.
        values["regimes"] = []
    for field in REFERENCE_FLAGS:
        values[field] = form.get(field) == "true"
    # An empty box means no period (brief item H5).
    values["retention_days"] = {
        name: text(form, f"retention_{name}").strip() or None for name in RETENTION_TYPES
    }
    values["reason"] = text(form, "reason").strip()
    try:
        validated = CustomerConfigIn(**values)
    except ValidationError as exc:
        errors = {str(err["loc"][0]): err["msg"].removeprefix("Value error, ") for err in exc.errors()}
        return _render_settings(request, db, user, config, values, errors, status_code=422)
    try:
        update = update_customer_config(
            db, config, validated.model_dump(exclude={"reason"}), user, reason=validated.reason
        )
    except ConfigValidationError as exc:
        return _render_settings(request, db, user, config, values, {exc.field: str(exc)}, status_code=422)
    except approval_service.ApprovalReasonError as exc:
        return _render_settings(request, db, user, config, values, {"reason": str(exc)}, status_code=422)
    saved = f"Saved {len(update.changes)} change(s); recorded in the audit trail" if update.changes else ""
    if update.held is not None:
        held = "The change that stops a regime applying is held for a second person's check"
        return redirect("/settings", msg=f"{saved}. {held}" if saved else held)
    return redirect("/settings", msg=saved or "No changes to save")


@router.get("/fallback-forms")
def fallback_forms(
    fmt: Literal["pdf", "docx"] = "pdf",
    user: User = Depends(page_permission(Action.VIEW)),
    config: CustomerConfig = Depends(get_customer_config),
):
    """Blank forms and the authority contacts, to print before they are needed."""
    return Response(
        content=fallback_service.export_pack(config, fmt=fmt, actor=user),
        media_type=draft_service.MEDIA_TYPES[fmt],
        headers={"Content-Disposition": f'attachment; filename="corvin-fallback-forms.{fmt}"'},
    )


def _new_incident_asks(config: CustomerConfig) -> dict[str, Any]:
    """What the page for a new incident asks this firm."""
    profile = profile_service.from_config(config)
    return {
        "asked": incident_view.asked_of(profile),
        "asks_awareness": laws.asks_awareness(config.entity_type),
        "under_mas": laws.mas_notice(profile) is not None,
    }


@router.get("/incidents/new")
def incident_new_page(
    request: Request,
    user: User = Depends(page_permission(Action.CREATE_INCIDENT)),
    config: CustomerConfig = Depends(get_customer_config),
):
    return _render(
        request,
        "incident_new.html",
        user,
        config,
        typed={},
        facts={},
        error=None,
        **_new_incident_asks(config),
    )


@router.post("/incidents/new")
def incident_new_submit(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.CREATE_INCIDENT)),
    config: CustomerConfig = Depends(get_customer_config),
    form: FormData = Depends(posted_form),
):
    try:
        incident = incident_service.create_incident(
            db,
            title=text(form, "title").strip() or "Untitled incident",
            description=text(form, "description"),
            source=IncidentSource.MANUAL,
            facts=_validated_facts(form),
            detected_at=form_times.read(form, "detected_at"),
            awareness_at=form_times.read(form, "awareness_at"),
            created_by=user,
        )
    except (FactsFormError, form_times.FormTimeError, incident_service.IncidentInputError) as exc:
        # The form again with everything typed, not a redirect to an empty one.
        response = _render(
            request,
            "incident_new.html",
            user,
            config,
            typed=form,
            facts=_facts_from_form(form),
            error=f"Nothing saved. {exc}",
            **_new_incident_asks(config),
        )
        response.status_code = 422
        return response
    return redirect(f"/incidents/{incident.id}", msg="Incident created")


@router.get("/incidents/{incident_id}")
def incident_detail(
    incident_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.VIEW)),
    config: CustomerConfig = Depends(get_customer_config),
):
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident

    latest_run = incident_service.latest_classification_run(incident)
    confirmed_run = incident_service.latest_confirmed_run(incident)
    # What people did. The records.committed events (keyed hashes of the
    # incident's records, brief item H4) are in the export and on the Audit page.
    events = (
        db.execute(
            select(AuditEvent)
            .where(AuditEvent.incident_id == incident.id, AuditEvent.event_type != records.COMMIT_EVENT)
            .order_by(AuditEvent.seq)
        )
        .scalars()
        .all()
    )
    major_at = clock_service.dora_classified_as_major_at(incident)
    profile = profile_service.governing(db, incident)
    # The newest run may be on the facts a repeat alert proposed, not yet
    # the incident's own (brief item C3).
    run_on_proposal = bool(
        latest_run
        and incident.fact_proposal
        and deciding_facts(latest_run.facts_snapshot)
        == deciding_facts({**incident.facts, **incident.fact_proposal["facts"]})
    )
    now = datetime.now(UTC)
    asked = incident_view.asked_of(profile, incident.facts)
    clocks = clock_service.compute_incident_clocks(incident, confirmed_run)
    provisional = clock_service.provisional_deadlines(incident, profile)
    return _render(
        request,
        "incident_detail.html",
        user,
        config,
        incident=incident,
        next_step=next_step_service.for_incident(incident, now, profile, config),
        report_forms=[
            status for form in FORMS if (status := form.status(incident, confirmed_run, config)) is not None
        ],
        rule_warnings=rules_service.warnings_for(db, incident),
        rules_not_started=rules_service.not_started(incident, profile),
        fact_groups=incident_view.fact_groups(incident.facts, config.default_timezone, asked),
        asked=asked,
        unknown_facts=incident_view.unknown_facts(incident, asked),
        blocking_checks=approval_service.blocking(incident),
        latest_run=latest_run,
        confirmed_run=confirmed_run,
        facts_changed_since_run=bool(
            latest_run
            and deciding_facts(latest_run.facts_snapshot) != deciding_facts(incident.facts)
            and not run_on_proposal
        ),
        settings_changed_since_run=bool(
            latest_run
            and not latest_run.is_confirmed
            and profile_service.run_is_outdated(incident, latest_run, profile)
        ),
        run_on_proposal=run_on_proposal,
        review_comparison=_review_comparison(confirmed_run, latest_run) if incident.review_opened_at else [],
        proposal_rows=_proposal_rows(incident),
        review_owner=review_service.owner(incident, confirmed_run),
        confirm_contested=(
            approval_service.confirm_needs_check(incident, latest_run)
            if latest_run and not latest_run.is_confirmed
            else {}
        ),
        checks=_check_items(user, reversed(incident.approvals)),
        # The Corvin exports an approved draft can have been sent as (brief item H1).
        sent_choices={
            d.id: draft_service.exported_files(db, d)
            for d in incident.drafts
            if d.status is DraftStatus.APPROVED
        },
        clocks=clocks,
        provisional=provisional,
        timeline=timeline_service.for_incident(incident, clocks, provisional, now),
        provisional_note=clock_service.provisional_note(incident),
        no_awareness_note=clock_service.no_awareness_note(incident, provisional),
        waits_for_awareness=clock_service.waits_for_awareness(incident, profile),
        # A time that is there stays on the page, to be corrected.
        asks_awareness=incident.awareness_at is not None or laws.asks_awareness(profile.get("entity_type")),
        decide_first=clock_service.decide_first(incident, profile),
        uk=_uk_reports(incident, confirmed_run),
        later_final=_later_final(incident, clocks),
        mas_call=(mas_call := _mas_call(incident, profile, config, now)),
        # When it was detected, while MAS's deadlines run from that or from later.
        mas_discovery=clock_service.first_detected(incident)[1] if mas_call and mas_call["state"] else None,
        # The record of a phone call is on its own card.
        drafts=[draft for draft in incident.drafts if not draft.is_call],
        newer_reports={d.id: dora_form_service.newer_report(incident, d) for d in incident.drafts},
        changed_lei=dora_form_service.changed_lei(incident, config),
        lei_now=config.dora_lei,
        after=_review_after(incident, confirmed_run, now),
        missing_facts=_labelled_missing_facts(latest_run),
        open_obligations=(still_open := incident_service.open_obligations(incident)),
        duties_besides=incident_service.duties_besides(still_open, incident),
        deadlines_unknown=incident_service.deadlines_unknown(incident),
        major_at=major_at,
        awareness_to_major=(
            _span(major_at - incident.awareness_at) if major_at and incident.awareness_at else None
        ),
        profile=profile,
        profile_text=profile_service.describe(profile),
        profile_stale=profile_service.run_is_behind(incident, confirmed_run),
        entity_types=ENTITY_TYPES,
        countries=laws.COUNTRIES,
        regime_labels=list(_REGIME_LABELS.items()),
        deadline_versions=_deadline_versions(deadline_service.history(db, incident)),
        anchor_labels=clock_service.ANCHOR_LABELS,
        closure_exceptions=incident_service.CLOSURE_EXCEPTIONS,
        allowed_exceptions=incident_service.allowed_exceptions(incident),
        undecided_repeat=incident_service.is_undecided_repeat(incident),
        combined_from=repeat_service.members(db, incident),
        combined_into=repeat_service.combined_with(db, incident),
        same_alert=incident_service.same_alert(db, incident),
        root_causes=incident_service.ROOT_CAUSES,
        erasure_bases=erasure_service.bases(profile),
        # A closed incident takes no changes until it is reopened.
        locked=incident.status is IncidentStatus.CLOSED,
        # An erased incident can't be changed (brief item H5): offer nothing.
        **({"can": lambda action: False} if incident.erased_at else {}),
        erasure_waiting=any(
            c.kind == approval_service.KIND_ERASURE and c.is_open for c in incident.approvals
        ),
        met=clock_service.met_milestones(incident),
        unchecked=clock_service.unchecked_milestones(incident),
        available_stages=duty_service.available_stages(incident, confirmed_run),
        open_duties=incident_service.open_duties(incident),
        people=(people := _people(incident, confirmed_run)),
        not_known_yet=draft_service.not_known_yet(incident),
        exemption_conditions=individuals_service.conditions(people["law"].regime) if people["law"] else {},
        pdpc={"form": individuals_service.PDPC_FORM, "phone": individuals_service.PDPC_PHONE},
        delays_told=duty_service.delays_told(incident),
        report_to_delay=duty_service.report_to_delay(incident, confirmed_run),
        events=events,
        reminders=(reminders := reminder_service.reminders_for(db, incident)),
        open_reminders=[r for r in reminders if r.is_open],
        escalation_steps=reminder_service.escalation_steps(get_settings()),
        now=now,
    )


def _uk_reports(incident: Incident, run) -> dict[str, Any]:
    """What the page says about the UK's reports besides their deadlines."""
    return {
        "phased": bool(run) and duty_service.sends_detailed_report(incident, run),
        "withdrawal": duty_service.uk_withdrawal_note(incident, run),
    }


def _later_final(incident: Incident, clocks: dict) -> tuple[date, date] | None:
    """The first and last day that can be given for a later final report."""
    window = incident_service.final_report_to_put_off(incident, clocks)
    return (window[0] + timedelta(days=1), window[1]) if window else None


def _mas_call(
    incident: Incident, profile: dict, config: CustomerConfig, now: datetime
) -> dict[str, Any] | None:
    """The phone call to MAS: what to say, or the record of it."""
    state = mas_call_service.state(incident, profile)
    records_of_calls = mas_call_service.calls(incident)
    if state is None and not records_of_calls:
        return None
    return {
        "state": state,
        "notice": laws.mas_notice(incident.regulatory_profile or profile),
        "sheet": mas_call_service.sheet(incident, config, now=now),
        "records": [
            {"call": call, "state": approval_service.submission_state(incident, call)}
            for call in records_of_calls
        ],
        "not_serious": mas_call_service.not_serious_after_all(incident),
    }


def _review_after(incident: Incident, run, now: datetime) -> dict[str, Any] | None:
    """The review after the incident, where one belongs to it: what was
    recorded, or what a UK firm put on the regulators' form about it."""
    if not duty_service.has_review(incident, run):
        return None
    due = duty_service.review_due(incident, run)
    if not post_incident_service.is_major(run):
        given = incident.uk_form or {}
        fields = [uk_form.BY_KEY[key] for key in duty_service.UK_REVIEW]
        return {
            "on_form": [(field.name, uk_form.answer_text(field, given.get(field.key))) for field in fields],
            "done": all(key in given for key in duty_service.UK_REVIEW),
            "due": due,
        }
    country = (incident.regulatory_profile or {}).get("member_state")
    return {
        "answers": post_incident_service.answers(incident),
        "done": not post_incident_service.missing(incident),
        "due": due,
        "choices": post_incident_service.DISRUPTED,
        "questions": post_incident_service.QUESTIONS,
        "today": legal_day(now, country),
        "seen": post_incident_service.version(incident),
    }


def _people(incident: Incident, run) -> dict[str, Any]:
    """Where telling the people a breach affects stands (GDPR Article 34, PDPA
    section 26D(2))."""
    exemption = individuals_service.exemption(incident, run)
    return {
        "law": individuals_service.law_of(run),
        "needed": individuals_service.to_be_told(run),
        "told_at": duty_service.individuals_told(incident),
        "exemption": exemption,
        "public": individuals_service.is_public(exemption),
        "forbidden": individuals_service.is_forbidden(exemption),
        "waiting": individuals_service.waiting(incident, run),
    }


def _labelled_missing_facts(run) -> dict[str, list[str]]:
    """incident_service.missing_facts with the labels of the facts form."""
    return {
        framework: [next_step_service.fact_label(name) for name in next_step_service.in_form_order(names)]
        for framework, names in incident_service.missing_facts(run).items()
    }


def _proposal_rows(incident: Incident) -> list[tuple[str, str, str]]:
    """(fact label, value now, value the repeat alert sent), in form order."""
    if not incident.fact_proposal:
        return []
    proposed = incident.fact_proposal["facts"]
    labels = {f.name: f.label for f in FACT_FIELDS}
    order = [f.name for f in FACT_FIELDS] + sorted(k for k in proposed if k not in labels)
    return [
        (
            labels.get(name, name.replace("_", " ")),
            review_service.value_text(incident.facts.get(name)),
            review_service.value_text(proposed[name]),
        )
        for name in order
        if name in proposed
    ]


def _review_comparison(confirmed_run, latest_run) -> list[tuple[str, str, str]]:
    """(regime, confirmed result, newest result) for each regime the
    confirmed decision evaluated, while a review is open."""
    if confirmed_run is None or latest_run is None:
        return []
    return [
        (law_name(fw), before["result"], latest_run.results.get(fw, {}).get("result", before["result"]))
        for fw, before in confirmed_run.results.items()
        if before["result"] != "not_applicable"
    ]


def _span(delta) -> str:
    """'2h 05m', '1d 3h'."""
    minutes = max(0, int(delta.total_seconds() // 60))
    days, minutes = divmod(minutes, 1440)
    hours, minutes = divmod(minutes, 60)
    return f"{days}d {hours}h" if days else f"{hours}h {minutes:02d}m"


def _deadline_versions(events: list[AuditEvent]) -> list[dict[str, Any]]:
    """Recorded deadline versions, newest first, with times parsed for display."""
    versions = []
    for event in reversed(events):
        items = [
            (framework, d["label"], datetime.fromisoformat(d["due_at"]), d["provisional"])
            for framework, clock in event.payload.get("clocks", {}).items()
            for d in clock["deadlines"]
        ]
        versions.append(
            {
                "version": event.payload.get("version"),
                "trigger": event.payload.get("trigger"),
                "at": event.created_at,
                "actor": event.actor_label,
                "items": sorted(items, key=lambda item: item[2]),
            }
        )
    return versions


@router.post("/incidents/{incident_id}/profile")
def incident_profile_submit(
    incident_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.CORRECT_PROFILE)),
    form: FormData = Depends(posted_form),
):
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    changes = {
        "entity_type": text(form, "entity_type"),
        "member_state": text(form, "member_state").strip(),
        "regimes": form.getlist("regimes"),
        "nis2_identified_entity": form.get("nis2_identified_entity") == "true",
        "nis2_trust_services": form.get("nis2_trust_services") == "true",
        "nis2_override_reason": text(form, "nis2_override_reason").strip(),
        **{field: form.get(field) == "true" for field in laws.PROFILE_FIELDS},
    }
    try:
        held = profile_service.correct(db, incident, actor=user, changes=changes, reason=text(form, "reason"))
    except profile_service.ProfileCorrectionError as exc:
        return redirect(f"/incidents/{incident.id}", err=str(exc), at="profile")
    if held is not None:
        return redirect(
            f"/incidents/{incident.id}",
            msg="Correction held for a second person's check: it would move a deadline later or drop "
            "a regime",
            at="profile",
        )
    db.refresh(incident)
    return redirect(
        f"/incidents/{incident.id}",
        msg=f"Regulatory profile corrected to version {(incident.regulatory_profile or {}).get('version')}",
        at="profile",
    )


@router.post("/incidents/{incident_id}/facts")
def incident_facts_submit(
    incident_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.EDIT_FACTS)),
    form: FormData = Depends(posted_form),
):
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    asked = incident_view.asked_of(profile_service.governing(db, incident), incident.facts)
    try:
        held = incident_service.update_facts(
            db,
            incident,
            facts=incident_view.not_shown(incident.facts, asked) | _validated_facts(form, incident.facts),
            detected_at=form_times.read(form, "detected_at", current=incident.detected_at),
            awareness_at=form_times.read(form, "awareness_at", current=incident.awareness_at),
            actor=user,
            reason=text(form, "change_reason"),
            seen=text(form, "seen"),
        )
    except (
        FactsFormError,
        form_times.FormTimeError,
        incident_service.IncidentInputError,
        approval_service.ApprovalReasonError,
    ) as exc:
        return redirect(f"/incidents/{incident.id}", err=f"Nothing saved. {exc}", at="facts")
    if held is not None:
        return redirect(
            f"/incidents/{incident.id}",
            msg=f"Facts updated. The new {approval_service.changed_values(held)} would move a deadline "
            "later, so it is held for a second person's check",
            at="classification",
        )
    if incident.review_opened_at is not None:
        return redirect(
            f"/incidents/{incident.id}",
            msg="Facts updated. They change the classification: review it below",
            at="classification",
        )
    latest = incident_service.latest_classification_run(incident)
    if latest and deciding_facts(latest.facts_snapshot) == deciding_facts(incident.facts):
        return redirect(f"/incidents/{incident.id}", msg="Facts updated", at="facts")
    return redirect(
        f"/incidents/{incident.id}", msg="Facts updated. Re-run classification", at="classification"
    )


@router.post("/incidents/{incident_id}/later-final")
def incident_later_final(
    incident_id: str,
    expected_on: str = Form(""),
    reason: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.EDIT_FACTS)),
):
    """Give a later day for the final report, for a second person to agree to."""
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    try:
        day = date.fromisoformat(expected_on)
    except ValueError:
        return redirect(f"/incidents/{incident.id}", err="Nothing saved. Choose the day", at="deadlines")
    try:
        held = incident_service.put_off_final_report(db, incident, expected_on=day, actor=user, reason=reason)
    except (incident_service.IncidentInputError, approval_service.ApprovalReasonError) as exc:
        return redirect(f"/incidents/{incident.id}", err=f"Nothing saved. {exc}", at="deadlines")
    if held is None:
        return redirect(
            f"/incidents/{incident.id}", msg="The final report is due on the new day", at="deadlines"
        )
    return redirect(
        f"/incidents/{incident.id}",
        msg="A second person is asked to agree. Until then the final report is due as before",
        at="checks",
    )


@router.post("/incidents/{incident_id}/later-discovery")
def incident_later_discovery(
    incident_id: str,
    form: FormData = Depends(posted_form),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.EDIT_FACTS)),
):
    """Give the time the firm found out how serious the incident is, for
    MAS's deadlines and for a second person to agree to."""
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    page = f"/incidents/{incident.id}"
    try:
        discovered_at = form_times.read(form, "discovered_at")
        if discovered_at is None:
            raise ValueError("Give the time")
        held = incident_service.record_discovery(
            db, incident, discovered_at=discovered_at, actor=user, reason=text(form, "reason")
        )
    except (ValueError, approval_service.ApprovalReasonError) as exc:
        return redirect(page, err=f"Nothing saved. {exc}", at="times")
    if held is None:
        return redirect(page, msg="Saved. MAS's deadlines run from this time", at="deadlines")
    return redirect(
        page,
        msg=(
            "A second person is asked to agree to the time of discovery. "
            "Until then the earlier deadlines stand"
        ),
        at="checks",
    )


@router.post("/incidents/{incident_id}/mas-call")
def incident_mas_call(
    incident_id: str,
    form: FormData = Depends(posted_form),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.RECORD_SUBMISSION)),
):
    """Record the phone call to MAS."""
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    page = f"/incidents/{incident.id}"
    try:
        called_at = form_times.read(form, "called_at") or datetime.now(UTC)
        mas_call_service.record(
            db,
            incident,
            called_at=called_at,
            caller=text(form, "caller"),
            answered_by=text(form, "answered_by"),
            note=text(form, "note"),
            actor=user,
        )
    except draft_service.AlreadySubmittedError as exc:
        return redirect(page, msg=f"{exc}: nothing more was recorded", at="mas-call")
    except (form_times.FormTimeError, draft_service.DraftNotAllowedError) as exc:
        return redirect(page, err=f"Nothing recorded. {exc}", at="mas-call")
    return redirect(page, msg="Call recorded. A second person is asked to check it", at="mas-call")


@router.post("/incidents/{incident_id}/post-incident-review")
def incident_post_incident_review(
    incident_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.EDIT_FACTS)),
    posted: FormData = Depends(posted_form),
):
    """Record the review after a major incident (DORA Article 13(2))."""
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    page, at = f"/incidents/{incident.id}", post_incident_service.SECTION
    try:
        changed = post_incident_service.save(
            db,
            incident,
            incident_service.latest_confirmed_run(incident),
            {key: text(posted, key) for key in post_incident_service.FIELDS},
            actor=user,
            seen=text(posted, "seen"),
        )
    except (post_incident_service.NotNeeded, post_incident_service.ReviewError) as exc:
        return redirect(page, err=f"Nothing saved. {exc}", at=at)
    if not changed:
        return redirect(page, msg="No changes to save", at=at)
    if lacking := post_incident_service.missing(incident):
        return redirect(page, msg=f"Saved. Still missing: {', '.join(lacking)}", at=at)
    return redirect(page, msg="Review saved", at=at)


@router.post("/incidents/{incident_id}/awareness")
def incident_awareness_submit(
    incident_id: str,
    awareness_at: str = Form(""),
    time_zone: str = Form("UTC"),
    use: str = Form(""),
    change_reason: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.EDIT_FACTS)),
):
    """Confirm the awareness time as shown, give another one, or take the
    sending system's claim (brief item H2)."""
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    typed = {"awareness_at": awareness_at, "time_zone": time_zone}
    try:
        target = (
            incident.claimed_awareness_at
            if use == "claim"
            else form_times.read(typed, "awareness_at", current=incident.awareness_at)
        )
        held = incident_service.confirm_awareness(
            db, incident, awareness_at=target, actor=user, reason=change_reason
        )
    except (
        form_times.FormTimeError,
        incident_service.IncidentInputError,
        approval_service.ApprovalReasonError,
    ) as exc:
        return redirect(f"/incidents/{incident.id}", err=f"Nothing saved. {exc}", at="times")
    if held is not None:
        return redirect(
            f"/incidents/{incident.id}",
            msg="The new awareness time would move a deadline later, so it is held for a second "
            "person's check",
            at="times",
        )
    return redirect(
        f"/incidents/{incident.id}", msg=f"Awareness time confirmed by {user.display_label()}", at="times"
    )


@router.post("/incidents/{incident_id}/reminders/acknowledge")
def incident_reminders_acknowledge(
    incident_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.ACKNOWLEDGE_REMINDERS)),
):
    """Someone is on it: the open reminders stop escalating (brief item H3)."""
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    count = reminder_service.acknowledge(db, incident, actor=user)
    if not count:
        return redirect(
            f"/incidents/{incident.id}", msg="No reminder was waiting for acknowledgement", at="reminders"
        )
    noun = "reminder" if count == 1 else "reminders"
    return redirect(
        f"/incidents/{incident.id}",
        msg=f"{count} {noun} acknowledged by {user.display_label()}",
        at="reminders",
    )


@router.post("/incidents/{incident_id}/classify")
def incident_classify_submit(
    incident_id: str, db: Session = Depends(get_db), user: User = Depends(page_permission(Action.CLASSIFY))
):
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    incident_service.run_classification(db, incident, user)
    return redirect(
        f"/incidents/{incident.id}",
        msg="Classification run. Review and confirm below",
        at="classification",
    )


@router.post("/incidents/{incident_id}/confirm")
def incident_confirm_submit(
    incident_id: str,
    run_id: str = Form(...),
    reason: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.CONFIRM_CLASSIFICATION)),
):
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    try:
        incident_service.confirm_classification(db, incident, run_id, user, reason=reason)
    except (
        incident_service.RunNotFoundError,
        incident_service.StaleClassificationError,
        incident_service.ProposalPendingError,
        approval_service.ApprovalReasonError,
    ) as exc:
        return redirect(f"/incidents/{incident.id}", err=str(exc), at="classification")
    if approval_service.blocking(incident):
        return redirect(
            f"/incidents/{incident.id}",
            msg=f"Classification confirmed by {user.display_label()}. A second person must check it",
        )
    return redirect(f"/incidents/{incident.id}", msg=f"Classification confirmed by {user.display_label()}")


def _check_or_redirect(
    db: Session, incident_id: str | None, approval_id: str, back: str, kinds: frozenset[str] | None
) -> Approval | RedirectResponse:
    """The check, if it belongs where the form was: an incident, or a page
    for checks on no incident (Settings, the Audit page's erasures), which
    names the kinds it shows."""
    check = db.get(Approval, approval_id)
    if check is None or check.incident_id != incident_id or (kinds is not None and check.kind not in kinds):
        return redirect(back, err="Check not found", at="checks" if incident_id else "")
    return check


def _approved_text(check: Approval) -> str:
    if check.kind == approval_service.KIND_ERASURE:
        return "Checked: the incident was erased"
    if check.kind == approval_service.KIND_PAYLOAD_ERASURE:
        return f"Checked: {check.payload.get('count', 0)} quarantined payload(s) were erased"
    if check.kind in approval_service.HELD_KINDS:
        return "Reviewed: the change stays" if check.emergency_at else "Change checked and applied"
    return "Decision checked"


def _rejected_text(check: Approval) -> str:
    if check.kind in approval_service.ERASURE_KINDS:
        return "You disagreed: nothing was erased"
    if check.kind in approval_service.HELD_KINDS:
        return "You disagreed: the change was " + ("undone" if check.emergency_at else "not applied")
    if check.kind == approval_service.KIND_SUBMISSION:
        return "You disagreed: the submission no longer counts and the milestone is open again"
    return "You disagreed: the classification is back under review"


def _alone_text(check: Approval) -> str:
    done = "Applied" if check.kind in approval_service.HELD_KINDS else "Settled"
    return f"{done} alone on the emergency path. Someone else must review it afterwards"


_STEPS = {
    "approve": (
        lambda db, check, user, text: approval_service.approve(db, check, actor=user, note=text),
        _approved_text,
    ),
    "reject": (
        lambda db, check, user, text: approval_service.reject(db, check, actor=user, note=text),
        _rejected_text,
    ),
    "emergency": (
        lambda db, check, user, text: approval_service.settle_alone(db, check, actor=user, reason=text),
        _alone_text,
    ),
}


# Settings shows the checks on no incident except the erasures, which are
# on the Audit page.
_SETTINGS_KINDS = frozenset(approval_service.HELD_KINDS)


def _decide_check(
    db: Session,
    incident_id: str | None,
    approval_id: str,
    verb: str,
    user: User,
    text: str,
    *,
    back: str | None = None,
    kinds: frozenset[str] | None = None,
):
    at = "checks" if incident_id else ""
    back = back or f"/incidents/{incident_id}"
    check = _check_or_redirect(db, incident_id, approval_id, back, kinds)
    if isinstance(check, RedirectResponse):
        return check
    step, done = _STEPS[verb]
    try:
        step(db, check, user, text)
    except (
        approval_service.ApprovalNotAllowed,
        approval_service.ApprovalReasonError,
        approval_service.ApprovalClosedError,
    ) as exc:
        return redirect(back, err=str(exc), at=at)
    return redirect(back, msg=done(check), at=at)


@router.post("/incidents/{incident_id}/approvals/{approval_id}/approve")
def incident_check_approve(
    incident_id: str,
    approval_id: str,
    note: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.DECIDE_CHECK)),
):
    return _decide_check(db, incident_id, approval_id, "approve", user, note)


@router.post("/incidents/{incident_id}/approvals/{approval_id}/reject")
def incident_check_reject(
    incident_id: str,
    approval_id: str,
    note: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.DECIDE_CHECK)),
):
    return _decide_check(db, incident_id, approval_id, "reject", user, note)


@router.post("/incidents/{incident_id}/approvals/{approval_id}/emergency")
def incident_check_settle_alone(
    incident_id: str,
    approval_id: str,
    reason: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.DECIDE_CHECK)),
):
    return _decide_check(db, incident_id, approval_id, "emergency", user, reason)


@router.post("/settings/approvals/{approval_id}/approve")
def settings_check_approve(
    approval_id: str,
    note: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.DECIDE_CHECK)),
):
    return _decide_check(
        db, None, approval_id, "approve", user, note, back="/settings", kinds=_SETTINGS_KINDS
    )


@router.post("/settings/approvals/{approval_id}/reject")
def settings_check_reject(
    approval_id: str,
    note: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.DECIDE_CHECK)),
):
    return _decide_check(db, None, approval_id, "reject", user, note, back="/settings", kinds=_SETTINGS_KINDS)


@router.post("/settings/approvals/{approval_id}/emergency")
def settings_check_settle_alone(
    approval_id: str,
    reason: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.DECIDE_CHECK)),
):
    return _decide_check(
        db, None, approval_id, "emergency", user, reason, back="/settings", kinds=_SETTINGS_KINDS
    )


@router.post("/incidents/{incident_id}/erasure")
def incident_erasure_request(
    incident_id: str,
    basis: str = Form(""),
    note: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.ERASE_PERSONAL_DATA)),
):
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    try:
        erasure_service.request_incident_erasure(db, incident, actor=user, basis=basis, note=note)
    except (erasure_service.ErasureError, erasure_service.ErasureInputError) as exc:
        return redirect(f"/incidents/{incident.id}", err=str(exc), at="closing")
    return redirect(
        f"/incidents/{incident.id}",
        msg="Erasure asked for. Nothing is erased until a second person agrees",
        at="checks",
    )


@router.post("/incidents/{incident_id}/proposal/accept")
def incident_proposal_accept(
    incident_id: str, db: Session = Depends(get_db), user: User = Depends(page_permission(Action.EDIT_FACTS))
):
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    try:
        incident_service.accept_fact_proposal(db, incident, user)
    except (incident_service.NoProposalError, incident_service.IncidentInputError) as exc:
        return redirect(f"/incidents/{incident.id}", err=str(exc), at="review")
    return redirect(
        f"/incidents/{incident.id}",
        msg="Facts from the repeat alert accepted. Review and confirm below",
        at="classification",
    )


@router.post("/incidents/{incident_id}/proposal/reject")
def incident_proposal_reject(
    incident_id: str,
    reason: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.CONFIRM_CLASSIFICATION)),
):
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    try:
        incident_service.reject_fact_proposal(db, incident, user, reason=reason)
    except (incident_service.NoProposalError, incident_service.ProposalReasonError) as exc:
        return redirect(f"/incidents/{incident.id}", err=str(exc), at="review")
    return redirect(
        f"/incidents/{incident.id}",
        msg="Facts from the repeat alert rejected. Re-confirm the classification below",
        at="classification",
    )


@router.post("/incidents/{incident_id}/close")
def incident_close_submit(
    incident_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.CLOSE_INCIDENT)),
    form: FormData = Depends(posted_form),
):
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    try:
        incident_service.close_incident(
            db,
            incident,
            actor=user,
            root_cause=text(form, "root_cause"),
            exception=text(form, "exception") or None,
            justification=text(form, "justification"),
        )
    except (
        incident_service.ClosureBlockedError,
        incident_service.ClosureExceptionError,
        incident_service.RootCauseError,
        incident_service.ReviewOpenError,
        incident_service.AwarenessMissingError,
        approval_service.ApprovalPendingError,
    ) as exc:
        return redirect(f"/incidents/{incident.id}", err=str(exc), at="closing")
    if incident.closure_exception:
        return redirect(f"/incidents/{incident.id}", msg="Incident closed with an exception")
    return redirect(f"/incidents/{incident.id}", msg="Incident closed")


@router.post("/repeat-check")
def repeat_check_submit(
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.CLASSIFY)),
    config: CustomerConfig = Depends(get_customer_config),
):
    """Look for DORA repeat incidents now, besides the monthly check."""
    if not repeat_service.applies(config):
        return redirect("/dashboard", err="The repeat check does not apply to this organisation")
    result = repeat_service.run_now(db, actor=user)
    if result is None:
        return redirect("/dashboard", err="A check for repeat incidents is already running")
    if not result.proposed:
        return redirect("/dashboard", msg="No new repeat incidents found")
    return redirect(
        f"/incidents/{result.proposed[0].id}",
        msg="These incidents may count as one major incident. Check the figures, then confirm",
    )


@router.post("/incidents/{incident_id}/reopen")
def incident_reopen_submit(
    incident_id: str,
    reason: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.REOPEN_INCIDENT)),
):
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    try:
        incident_service.reopen_incident(db, incident, actor=user, reason=reason)
    except (incident_service.NotClosedError, approval_service.ApprovalReasonError) as exc:
        return redirect(f"/incidents/{incident.id}", err=str(exc), at="closing")
    return redirect(f"/incidents/{incident.id}", msg="Incident reopened. It can be changed again")


# --- drafts -----------------------------------------------------------------


def _draft_or_redirect(db: Session, incident_id: str, draft_id: str) -> Draft | RedirectResponse:
    draft = db.get(Draft, draft_id)
    if draft is None or draft.incident_id != incident_id:
        return redirect(f"/incidents/{incident_id}", err="Draft not found", at="drafts")
    return draft


@router.post("/incidents/{incident_id}/drafts")
def incident_generate_draft_submit(
    incident_id: str,
    framework: str = Form(...),
    stage: str = Form(...),
    rest_to_follow: bool = Form(False),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.GENERATE_DRAFT)),
    config: CustomerConfig = Depends(get_customer_config),
):
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    try:
        draft = draft_service.generate_incident_draft(
            db,
            incident,
            config,
            framework=framework,
            stage=stage,
            actor=user,
            rest_to_follow=rest_to_follow,
        )
    except draft_service.DraftNotAllowedError as exc:
        return redirect(f"/incidents/{incident.id}", err=str(exc), at="drafts")
    return redirect(
        f"/incidents/{incident.id}",
        msg=f"Draft generated: {_draft_name(draft)}",
        at=f"draft-{draft.id}",
    )


@router.post("/incidents/{incident_id}/individuals-exemption")
def incident_individuals_exemption(
    incident_id: str,
    condition: str = Form(""),
    reason: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.EXEMPT_NOTICE)),
):
    """Ask a second person to agree that the people affected need not be told
    one by one (GDPR Article 34(3)), or at all (PDPA section 26D(5) to (7))."""
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    run = incident_service.latest_confirmed_run(incident)
    try:
        individuals_service.claim(db, incident, run, condition=condition, reason=reason, actor=user)
    except (individuals_service.ExemptionError, approval_service.ApprovalReasonError) as exc:
        return redirect(f"/incidents/{incident_id}", err=str(exc), at="drafts")
    return redirect(
        f"/incidents/{incident_id}",
        msg="A second person is asked to agree. Until then the people affected are still owed the notice",
        at="checks",
    )


@router.post("/incidents/{incident_id}/drafts/{draft_id}/edit")
def incident_edit_draft_submit(
    incident_id: str,
    draft_id: str,
    content: str = Form(...),
    seen: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.EDIT_DRAFT)),
):
    draft = _draft_or_redirect(db, incident_id, draft_id)
    if isinstance(draft, RedirectResponse):
        return draft
    try:
        draft_service.edit_draft(db, draft, content=content, actor=user, seen=seen)
    except draft_service.DraftNotAllowedError as exc:
        return redirect(f"/incidents/{incident_id}", err=str(exc), at=f"draft-{draft_id}")
    return redirect(f"/incidents/{incident_id}", msg="Draft updated", at=f"draft-{draft_id}")


@router.post("/incidents/{incident_id}/drafts/{draft_id}/correction")
def incident_start_correction_submit(
    incident_id: str,
    draft_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.START_CORRECTION)),
):
    draft = _draft_or_redirect(db, incident_id, draft_id)
    if isinstance(draft, RedirectResponse):
        return draft
    try:
        correction = draft_service.start_correction(db, draft, actor=user)
    except draft_service.DraftNotAllowedError as exc:
        return redirect(f"/incidents/{incident_id}", err=str(exc), at=f"draft-{draft_id}")
    return redirect(
        f"/incidents/{incident_id}",
        msg=f"Correction started: {_draft_name(correction)}",
        at=f"draft-{correction.id}",
    )


@router.post("/incidents/{incident_id}/drafts/{draft_id}/approve")
def incident_approve_draft(
    incident_id: str,
    draft_id: str,
    seen: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.APPROVE_DRAFT)),
):
    draft = _draft_or_redirect(db, incident_id, draft_id)
    if isinstance(draft, RedirectResponse):
        return draft
    try:
        draft_service.approve_draft(db, draft, actor=user, seen=seen)
    except draft_service.DraftNotAllowedError as exc:
        return redirect(f"/incidents/{incident_id}", err=str(exc), at=f"draft-{draft_id}")
    return redirect(
        f"/incidents/{incident_id}",
        msg=f"Text approved. Export it, send that file to {draft.receiver}, then record it as sent",
        at=f"draft-{draft_id}",
    )


_MAX_UPLOAD_BYTES = 50 * 1024 * 1024


def _uploaded(item) -> tuple[str, str] | None:
    """(sha256, file name) of a file chosen in a form, or None. Only the
    hash is kept: Corvin stores no copy of what was sent (brief item H1)."""
    if not isinstance(item, StarletteUploadFile) or not item.filename:
        return None
    if (item.size or 0) > _MAX_UPLOAD_BYTES:
        raise ValueError("The file is larger than 50 MB")
    opened: Any = item.file  # a SpooledTemporaryFile, which mypy knows only as BinaryIO
    return hashlib.file_digest(opened, "sha256").hexdigest(), item.filename[:200]


@router.post("/incidents/{incident_id}/drafts/{draft_id}/submitted")
def incident_mark_draft_submitted(
    incident_id: str,
    draft_id: str,
    form: FormData = Depends(posted_form),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.RECORD_SUBMISSION)),
):
    draft = _draft_or_redirect(db, incident_id, draft_id)
    if isinstance(draft, RedirectResponse):
        return draft
    try:
        submitted_at = form_times.read(form, "submitted_at")
        choice = text(form, "sent_file") or "upload"
        sent_name = None
        if choice == "upload":
            upload = _uploaded(form.get("sent_upload"))
            if upload is None:
                raise ValueError("Choose the exported file you sent, or upload the file you sent")
            choice, sent_name = upload
        receipt = _uploaded(form.get("receipt_upload"))
    except ValueError as exc:
        return redirect(f"/incidents/{incident_id}", err=f"Nothing recorded. {exc}", at=f"draft-{draft_id}")
    try:
        draft = draft_service.mark_draft_submitted(
            db,
            draft,
            actor=user,
            submitted_at=submitted_at,
            sent_file_sha256=choice,
            sent_file_name=sent_name,
            authority_reference=text(form, "authority_reference"),
            receipt_sha256=receipt[0] if receipt else None,
        )
    except draft_service.AlreadySubmittedError as exc:
        return redirect(
            f"/incidents/{incident_id}", msg=f"{exc}: nothing more was recorded", at=f"draft-{draft_id}"
        )
    except draft_service.DraftNotAllowedError as exc:
        return redirect(f"/incidents/{incident_id}", err=f"Nothing recorded. {exc}", at=f"draft-{draft_id}")
    if not draft.submission_verified:
        return redirect(
            f"/incidents/{incident_id}",
            msg=(
                "Recorded as sent, but unverified: there is no reference or receipt for this time. "
                "Add the authority's answer when it comes. A second person must check it"
                if draft.to_authority
                else "Recorded as sent, but unverified: nothing shows this time. "
                "A second person must check it"
            ),
            at=f"draft-{draft_id}",
        )
    return redirect(
        f"/incidents/{incident_id}",
        msg=(
            "Recorded as sent; a second person must check it"
            if draft.stage.value in clock_service.NOTICES
            else "Recorded as sent. Dependent clocks now run from this time; a second person must check it"
        ),
        at=f"draft-{draft_id}",
    )


_ANSWER_TEXT = {
    "accepted": "Recorded: the authority accepted it",
    "rejected": "Recorded: the authority rejected it. Its deadline is due again; start a correction",
    "receipt": "Recorded the authority's receipt",
}


@router.post("/incidents/{incident_id}/drafts/{draft_id}/authority-answer")
def incident_authority_answer(
    incident_id: str,
    draft_id: str,
    form: FormData = Depends(posted_form),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.RECORD_SUBMISSION)),
):
    draft = _draft_or_redirect(db, incident_id, draft_id)
    if isinstance(draft, RedirectResponse):
        return draft
    outcome = text(form, "outcome")
    if outcome not in draft_service.ANSWERS:
        return redirect(
            f"/incidents/{incident_id}",
            err="Nothing recorded. Choose the authority's answer",
            at=f"draft-{draft_id}",
        )
    try:
        receipt = _uploaded(form.get("receipt_upload"))
        draft_service.record_authority_answer(
            db,
            draft,
            outcome=outcome,
            actor=user,
            authority_reference=text(form, "authority_reference"),
            receipt_sha256=receipt[0] if receipt else None,
            note=text(form, "note"),
        )
    except (ValueError, draft_service.DraftNotAllowedError) as exc:
        return redirect(f"/incidents/{incident_id}", err=f"Nothing recorded. {exc}", at=f"draft-{draft_id}")
    return redirect(f"/incidents/{incident_id}", msg=_ANSWER_TEXT[outcome], at=f"draft-{draft_id}")


@router.post("/incidents/{incident_id}/drafts/{draft_id}/export")
def incident_export_draft_submit(
    incident_id: str,
    draft_id: str,
    fmt: str = Form(...),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.EXPORT_DRAFT)),
):
    draft = _draft_or_redirect(db, incident_id, draft_id)
    if isinstance(draft, RedirectResponse):
        return draft
    incident = draft.incident
    try:
        data = draft_service.export_draft(db, draft, incident, fmt=fmt, actor=user)
    except (draft_service.DraftNotAllowedError, ValueError) as exc:
        return redirect(f"/incidents/{incident_id}", err=str(exc), at=f"draft-{draft_id}")
    return Response(
        content=data,
        media_type=draft_service.MEDIA_TYPES[fmt],
        headers={
            "Content-Disposition": f'attachment; filename="{draft_service.export_filename(draft, fmt)}"'
        },
    )
