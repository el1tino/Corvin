"""The official DORA form of an incident: what Corvin knows already, and the
questions a person answers. Every rule lives in services.dora_form_service
and the fields in drafting.dora_form."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
from starlette.datastructures import FormData

from ..auth.deps import page_permission
from ..database import get_db
from ..drafting import dora_form
from ..models import CustomerConfig, Incident, IncidentStatus, User
from ..page_messages import redirect
from ..services import clock_service, dora_form_service, incident_service, permissions
from ..services.permissions import Action
from . import form_times
from .deps import get_customer_config
from .forms import posted_form, text
from .routes_dashboard import _incident_or_redirect, _render

router = APIRouter(tags=["dashboard"])

_SEVERAL = ("choices", "figures", "countries")
_YES_NO = {True: "yes", False: "no"}


def _in_boxes(incident: Incident) -> dict[str, Any]:
    """Each stored answer as its box on the page shows it."""
    return {
        number: _YES_NO[value]
        if isinstance(value, bool)
        else datetime.fromisoformat(value)
        if dora_form.BY_NUMBER[number].kind == "time"
        else value
        for number, value in dora_form_service.answers_for(incident).items()
    }


def _typed(form: FormData) -> dict[str, Any]:
    """The same from a form sent back, as it was typed."""
    return {
        f.number: [v for v in form.getlist(f.number) if isinstance(v, str) and v]
        if f.kind in _SEVERAL
        else text(form, f.number)
        for f in dora_form.ASKED
    }


def _page(
    request: Request,
    user: User,
    config: CustomerConfig,
    incident: Incident,
    *,
    boxes: dict[str, Any],
    zone: str = "",
    errors: dict[str, str] | None = None,
):
    run = incident_service.latest_confirmed_run(incident)
    stage = dora_form_service.report_due(incident, run)
    entries = dora_form_service.entries(incident, run, config, stage)
    due = {entry.field.number for entry in dora_form.for_report(entries, stage)}
    editable = (
        permissions.allowed(user, Action.EDIT_FACTS)
        and incident.status is not IncidentStatus.CLOSED
        and incident.erased_at is None
    )
    response = _render(
        request,
        "dora_form.html",
        user,
        config,
        incident=incident,
        report=clock_service.STAGE_LABEL[stage],
        sections=[
            (number, title, [e for e in entries.values() if e.field.section == number])
            for number, title in dora_form.SECTIONS.items()
        ],
        due=due,
        missing=dora_form_service.missing(incident, run, config, stage),
        is_shown=dora_form_service.is_shown,
        choice_groups=dora_form.choice_groups,
        home=config.member_state,
        editable=editable,
        boxes=boxes,
        zone=zone,
        errors=errors or {},
        seen=dora_form_service.version(incident),
    )
    response.status_code = 422 if errors else 200
    return response


@router.get("/incidents/{incident_id}/dora-form")
def dora_form_page(
    incident_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.VIEW)),
    config: CustomerConfig = Depends(get_customer_config),
):
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    try:
        return _page(request, user, config, incident, boxes=_in_boxes(incident))
    except dora_form_service.FormNotNeeded as exc:
        return redirect(f"/incidents/{incident.id}", err=str(exc))


@router.post("/incidents/{incident_id}/dora-form")
def dora_form_submit(
    incident_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.EDIT_FACTS)),
    config: CustomerConfig = Depends(get_customer_config),
    form: FormData = Depends(posted_form),
):
    incident = _incident_or_redirect(db, incident_id)
    if isinstance(incident, RedirectResponse):
        return incident
    typed = _typed(form)
    stored = _in_boxes(incident)
    values: dict[str, Any] = dict(typed)
    unread: dict[str, str] = {}
    for field in dora_form.ASKED:
        if field.kind == "time":
            try:
                values[field.number] = form_times.read(
                    form, field.number, current=stored.get(field.number), label="the time"
                )
            except form_times.FormTimeError as exc:
                unread[field.number] = f"Field {field.number}: {exc}"
    try:
        changed = dora_form_service.save(
            db,
            incident,
            {number: value for number, value in values.items() if number not in unread},
            actor=user,
            home=config.member_state,
            seen=text(form, "seen"),
            refused=unread,
        )
        if not changed:
            return redirect(f"/incidents/{incident.id}/dora-form", msg="No changes to save")
        status = dora_form_service.status(incident, incident_service.latest_confirmed_run(incident), config)
    except dora_form_service.FormNotNeeded as exc:
        return redirect(f"/incidents/{incident.id}", err=str(exc))
    except dora_form_service.AnswersRefused as exc:
        return _page(
            request, user, config, incident, boxes=typed, zone=text(form, "time_zone"), errors=exc.errors
        )
    lacking = len(status.missing) if status else 0
    if lacking:
        return redirect(
            f"/incidents/{incident.id}/dora-form",
            msg=f"Saved. {lacking} answer{'' if lacking == 1 else 's'} still missing",
        )
    return redirect(
        f"/incidents/{incident.id}",
        msg="DORA form saved. Nothing is missing, so the report can be drafted",
        at="drafts",
    )
