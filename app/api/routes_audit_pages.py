"""The Audit page: the whole trail for compliance and admins, with on-demand
verification. Every rule lives in services.audit_log_service, shared with
/api/audit."""

from __future__ import annotations

import json
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..auth.deps import page_permission
from ..config import get_settings
from ..database import get_db
from ..models import CustomerConfig, User
from ..services import audit_log_service, webhook_service
from ..services.permissions import Action
from .deps import get_customer_config
from .routes_dashboard import _redirect, _render, templates

router = APIRouter(tags=["dashboard"])


def audit_url(kind: str = audit_log_service.DEFAULT_KIND, q: str = "", page: int = 1) -> str:
    params = {}
    if kind != audit_log_service.DEFAULT_KIND:
        params["kind"] = kind
    if q:
        params["q"] = q
    if page > 1:
        params["page"] = page
    return "/audit" + (f"?{urlencode(params)}" if params else "")


templates.env.globals["audit_url"] = audit_url


# Webhook calls shown under the trail; the API lists more (brief item H2).
RECENT_DELIVERIES = 25


@router.get("/audit")
def audit_page(
    request: Request,
    kind: str = audit_log_service.DEFAULT_KIND,
    q: str = "",
    page: int = 1,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.VIEW_AUDIT_TRAIL)),
    config: CustomerConfig = Depends(get_customer_config),
):
    kind = audit_log_service.normalize_kind(kind)
    q = q.strip()[: audit_log_service.MAX_QUERY_LENGTH]
    return _render(
        request,
        "audit.html",
        user,
        config,
        kind=kind,
        kinds=audit_log_service.KINDS,
        q=q,
        page=audit_log_service.load_page(db, kind, q, page),
        last_check=audit_log_service.last_verification(db),
        signing=audit_log_service.checkpoint_status(db, get_settings()),
        deliveries=webhook_service.deliveries(db, limit=RECENT_DELIVERIES),
    )


@router.post("/audit/verify")
def audit_verify(
    db: Session = Depends(get_db), user: User = Depends(page_permission(Action.VERIFY_AUDIT_TRAIL))
):
    result = audit_log_service.verify_and_record(db, user)
    if result.ok:
        return _redirect("/audit", msg=f"Audit trail intact: all {result.events_checked} events verified")
    return _redirect(
        "/audit",
        err=f"Audit trail BROKEN at event #{result.first_broken_seq}. {result.detail}",
    )


@router.post("/audit/checkpoint")
def audit_checkpoint_download(
    db: Session = Depends(get_db), user: User = Depends(page_permission(Action.ISSUE_CHECKPOINT))
):
    """Sign a checkpoint and hand it over as a one-line file, ready to append
    to wherever checkpoints are kept outside Corvin."""
    try:
        checkpoint = audit_log_service.issue_checkpoint(
            db, get_settings(), actor_label=user.display_label(), actor_id=user.id
        )
    except audit_log_service.CheckpointRefused as exc:
        return _redirect("/audit", err=str(exc))
    return Response(
        content=json.dumps(checkpoint, sort_keys=True) + "\n",
        media_type="application/jsonl",
        headers={
            "Content-Disposition": f'attachment; filename="corvin-checkpoint-{checkpoint["seq"]}.jsonl"'
        },
    )
