"""The Audit page: the whole trail for compliance and admins, with on-demand
verification. Every rule lives in services.audit_log_service, shared with
/api/audit."""

from __future__ import annotations

import json
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..audit.checkpoint import key_id
from ..auth.deps import page_permission
from ..config import get_settings
from ..database import get_db
from ..models import CustomerConfig, User
from ..page_messages import redirect
from ..services import (
    approval_service,
    audit_log_service,
    erasure_service,
    profile_service,
    retention_service,
    webhook_service,
)
from ..services.permissions import Action
from .deps import get_customer_config
from .forms import page_number
from .routes_dashboard import _check_items, _decide_check, _render, templates

router = APIRouter(tags=["dashboard"])


def audit_url(kind: str = audit_log_service.PAGE_KIND, q: str = "", page: int = 1) -> str:
    params: dict[str, str | int] = {}
    if kind != audit_log_service.PAGE_KIND:
        params["kind"] = kind
    if q:
        params["q"] = q
    if page > 1:
        params["page"] = page
    return "/audit" + (f"?{urlencode(params)}" if params else "")


templates.env.globals["audit_url"] = audit_url
templates.env.filters["key_id"] = key_id


# Webhook calls shown under the trail; the API lists more (brief item H2).
RECENT_DELIVERIES = 25


@router.get("/audit")
def audit_page(
    request: Request,
    kind: str = audit_log_service.PAGE_KIND,
    q: str = "",
    page: str = "",
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.VIEW_AUDIT_TRAIL)),
    config: CustomerConfig = Depends(get_customer_config),
):
    kind = audit_log_service.normalize_kind(kind, audit_log_service.PAGE_KIND)
    q = q.strip()[: audit_log_service.MAX_QUERY_LENGTH]
    return _render(
        request,
        "audit.html",
        user,
        config,
        kind=kind,
        kinds=audit_log_service.KINDS,
        q=q,
        hidden=audit_log_service.count_events(db, "records", q) if kind == audit_log_service.PAGE_KIND else 0,
        page=audit_log_service.load_page(db, kind, q, page_number(page)),
        last_check=audit_log_service.last_verification(db),
        last_collected=audit_log_service.last_verifier_export(db),
        signing=audit_log_service.checkpoint_status(db, get_settings()),
        deliveries=webhook_service.deliveries(db, limit=RECENT_DELIVERIES),
        # Listed for a person to erase; nothing goes by itself (brief item H5).
        retention=retention_service.due(db, config),
        payload_basis=erasure_service.bases(profile_service.from_config(config))["retention_ended"],
        payload_checks=_check_items(user, retention_service.payload_checks(db)),
    )


_PAYLOAD_KINDS = frozenset({approval_service.KIND_PAYLOAD_ERASURE})


@router.post("/audit/retention/webhook-payloads")
def audit_payload_erasure_request(
    note: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.ERASE_PERSONAL_DATA)),
    config: CustomerConfig = Depends(get_customer_config),
):
    try:
        check = erasure_service.request_payload_erasure(db, config, actor=user, note=note)
    except (erasure_service.ErasureError, erasure_service.ErasureInputError) as exc:
        return redirect("/audit", err=str(exc))
    return redirect(
        "/audit",
        msg=(
            f"Erasure of {check.payload['count']} payload(s) asked for. "
            "Nothing is erased until a second person agrees"
        ),
    )


@router.post("/audit/approvals/{approval_id}/approve")
def audit_check_approve(
    approval_id: str,
    note: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.DECIDE_CHECK)),
):
    return _decide_check(db, None, approval_id, "approve", user, note, back="/audit", kinds=_PAYLOAD_KINDS)


@router.post("/audit/approvals/{approval_id}/reject")
def audit_check_reject(
    approval_id: str,
    note: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.DECIDE_CHECK)),
):
    return _decide_check(db, None, approval_id, "reject", user, note, back="/audit", kinds=_PAYLOAD_KINDS)


@router.post("/audit/verify")
def audit_verify(
    db: Session = Depends(get_db), user: User = Depends(page_permission(Action.VERIFY_AUDIT_TRAIL))
):
    result = audit_log_service.verify_and_record(db, user)
    if result.ok:
        return redirect("/audit", msg=f"Audit trail intact: all {result.events_checked} events verified")
    return redirect(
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
        return redirect("/audit", err=str(exc))
    return Response(
        content=json.dumps(checkpoint, sort_keys=True) + "\n",
        media_type="application/jsonl",
        headers={
            "Content-Disposition": f'attachment; filename="corvin-checkpoint-{checkpoint["seq"]}.jsonl"'
        },
    )
