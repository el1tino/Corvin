"""The page of an official report form of an incident (services/report_forms.py):
what Corvin knows already, and the questions a person answers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from itertools import groupby
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
from starlette.datastructures import FormData

from ..auth.deps import page_permission
from ..database import get_db
from ..drafting.form import Entry, FormField
from ..models import CustomerConfig, Incident, IncidentStatus, User
from ..page_messages import redirect
from ..services import clock_service, incident_service, permissions
from ..services.official_form import AnswersRefused, FormNotNeeded, OfficialForm
from ..services.permissions import Action
from . import form_times
from .deps import get_customer_config, requested_form
from .forms import posted_form, text
from .routes_dashboard import _incident_or_redirect, _render

router = APIRouter(tags=["dashboard"])

_SEVERAL = ("choices", "figures", "countries")
_TIMES = ("time", "expected")
_YES_NO = {True: "yes", False: "no"}


@dataclass
class Block:
    """Questions that belong together: a whole part of the form, or one
    row of it, such as an affected service."""

    title: str
    shown: list[Entry] = field(default_factory=list)
    optional: list[Entry] = field(default_factory=list)  # the report can go without
    early: list[Entry] = field(default_factory=list)  # asked in a later report
    folded: list[Entry] = field(default_factory=list)  # cannot apply


def _blocks(form: OfficialForm, questions: list[Entry], errors: dict[str, str]) -> list[Block]:
    blocks = []
    for title, entries in groupby(questions, key=lambda entry: entry.field.group):
        block = Block(title)
        beside = block.shown
        for entry in entries:
            if entry.field.key in errors:
                block.shown.append(entry)
            elif not entry.due and entry.needed is None:
                block.early.append(entry)
            elif not form.is_shown(entry):
                block.folded.append(entry)
            else:
                # "Only if ..." is about the question before it, so it stays with that one.
                if not entry.field.only_if:
                    beside = block.optional if entry.needed is None else block.shown
                beside.append(entry)
        blocks.append(block)
    return blocks


def _in_boxes(form: OfficialForm, incident: Incident) -> dict[str, Any]:
    """Each stored answer as its box on the page shows it."""
    kinds = {f.key: f.kind for f in form.asked}
    return {
        key: _YES_NO[value]
        if isinstance(value, bool)
        else datetime.fromisoformat(value)
        if kinds[key] in _TIMES
        else value
        for key, value in form.answers_for(incident).items()
    }


def _typed(asked: list[FormField], posted: FormData) -> dict[str, Any]:
    """The same from a form sent back, as it was typed."""
    return {
        f.key: [v for v in posted.getlist(f.key) if isinstance(v, str) and v]
        if f.kind in _SEVERAL
        else text(posted, f.key)
        for f in asked
    }


def _page(
    request: Request,
    user: User,
    config: CustomerConfig,
    form: OfficialForm,
    incident: Incident,
    *,
    boxes: dict[str, Any],
    zone: str = "",
    errors: dict[str, str] | None = None,
):
    run = incident_service.latest_confirmed_run(incident)
    stage = form.report_due(incident, run)
    assert run is not None  # no report is due without a decision
    errors = errors or {}
    entries = form.entries(incident, run, config, stage)
    editable = (
        permissions.allowed(user, Action.EDIT_FACTS)
        and incident.status is not IncidentStatus.CLOSED
        and incident.erased_at is None
    )
    sections = []
    for title, fields in form.sections(entries):
        kept_by_corvin = [entry for entry in fields if entry.field.kind == "given"]
        portal = [entry for entry in fields if entry.field.kind == "portal"]
        questions = [entry for entry in fields if entry not in (*kept_by_corvin, *portal)]
        sections.append(
            {
                "title": title,
                "fields": fields,
                "ready": kept_by_corvin,
                "portal": portal,
                "questions": questions,
                "blocks": _blocks(form, questions, errors),
            }
        )
    response = _render(
        request,
        "official_form.html",
        user,
        config,
        incident=incident,
        form=form,
        report=clock_service.STAGE_LABEL[stage],
        sections=sections,
        due={entry.field.key for entry in form.for_report(entries, stage)},
        missing=form.missing(incident, run, config, stage),
        home=config.member_state,
        editable=editable,
        boxes=boxes,
        zone=zone,
        errors=errors,
        seen=form.version(incident),
    )
    response.status_code = 422 if errors else 200
    return response


@router.get("/incidents/{incident_id}/dora-form")
@router.get("/incidents/{incident_id}/uk-form")
@router.get("/incidents/{incident_id}/mas-form")
def form_page(
    incident_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.VIEW)),
    config: CustomerConfig = Depends(get_customer_config),
    form: OfficialForm = Depends(requested_form),
):
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    try:
        return _page(request, user, config, form, incident, boxes=_in_boxes(form, incident))
    except FormNotNeeded as exc:
        return redirect(f"/incidents/{incident.id}", err=str(exc))


@router.post("/incidents/{incident_id}/dora-form")
@router.post("/incidents/{incident_id}/uk-form")
@router.post("/incidents/{incident_id}/mas-form")
def form_submit(
    incident_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.EDIT_FACTS)),
    config: CustomerConfig = Depends(get_customer_config),
    form: OfficialForm = Depends(requested_form),
    posted: FormData = Depends(posted_form),
):
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    page = f"/incidents/{incident.id}/{form.page}"
    run = incident_service.latest_confirmed_run(incident)
    try:
        stage = form.report_due(incident, run)
    except FormNotNeeded as exc:
        return redirect(f"/incidents/{incident.id}", err=str(exc))
    assert run is not None  # no report is due without a decision
    # A question the page did not ask keeps its answer.
    on_page = form.entries(incident, run, config, stage)
    asked = [f for f in form.asked if f.key in on_page]
    typed = _typed(asked, posted)
    stored = _in_boxes(form, incident)
    values: dict[str, Any] = dict(typed)
    unread: dict[str, str] = {}
    for f in asked:
        if f.kind in _TIMES:
            try:
                values[f.key] = form_times.read(posted, f.key, current=stored.get(f.key), label="the time")
            except form_times.FormTimeError as exc:
                unread[f.key] = f"{f.label}: {exc}"
    try:
        changed = form.save(
            db,
            incident,
            {key: value for key, value in values.items() if key not in unread},
            actor=user,
            home=config.member_state,
            seen=text(posted, "seen"),
            refused=unread,
        )
        if not changed:
            return redirect(page, msg="No changes to save")
        status = form.status(incident, run, config)
    except FormNotNeeded as exc:
        return redirect(f"/incidents/{incident.id}", err=str(exc))
    except AnswersRefused as exc:
        return _page(
            request,
            user,
            config,
            form,
            incident,
            boxes=typed,
            zone=text(posted, "time_zone"),
            errors=exc.errors,
        )
    lacking = len(status.missing) if status else 0
    if lacking:
        return redirect(page, msg=f"Saved. {lacking} answer{'' if lacking == 1 else 's'} still missing")
    return redirect(
        f"/incidents/{incident.id}",
        msg=f"{form.name} saved. Nothing is missing, so the report can be drafted",
        at="drafts",
    )
