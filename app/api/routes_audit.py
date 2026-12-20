from __future__ import annotations

import json
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..auth.deps import api_permission
from ..config import get_settings
from ..database import get_db
from ..models import CustomerConfig, Incident, User
from ..schemas.incident import PayloadErasureIn
from ..services import audit_log_service, erasure_service, retention_service
from ..services.permissions import Action
from .deps import get_customer_config, get_incident_or_404
from .serializers import serialize_approval

router = APIRouter(prefix="/api/incidents/{incident_id}/audit", tags=["audit"])


@router.get("")
def get_audit_trail(
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.VIEW)),
) -> dict:
    return audit_log_service.export_incident_trail(db, get_settings(), incident.id)


@router.get("/export")
def download_audit_trail(
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.VIEW)),
) -> Response:
    """A single machine-verifiable JSON file for this incident's full audit
    trail (build spec: export as human-readable timeline plus a
    machine-verifiable file. This endpoint serves both in one document,
    since the timeline is itself derived from the verifiable event list).
    It carries the whole chain without other incidents' content, so
    scripts/verify_audit_export.py can check it on its own.
    """
    export = audit_log_service.export_incident_trail(db, get_settings(), incident.id)
    body = json.dumps(export, indent=2, sort_keys=True)
    filename = f"{incident.id}-audit-trail.json"
    return Response(
        content=body,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# --- the whole trail (compliance and admin) ----------------------------------------

trail_router = APIRouter(prefix="/api/audit", tags=["audit"])


@trail_router.get("")
def list_audit_events(
    response: Response,
    kind: str = Query(default="all", description="all, incidents, accounts, settings or verifications"),
    q: str = Query(default="", max_length=audit_log_service.MAX_QUERY_LENGTH),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.VIEW_AUDIT_TRAIL)),
) -> list[dict]:
    """Every audit event, newest first, including those that belong to no
    incident (accounts, settings). The total is in X-Total-Count."""
    kind = audit_log_service.normalize_kind(kind)
    response.headers["X-Total-Count"] = str(audit_log_service.count_events(db, kind, q))
    events = audit_log_service.list_events(db, kind, q, limit=limit, offset=offset)
    return [audit_log_service.serialize_event(e) for e in events]


@trail_router.post("/verify")
def verify_audit_trail(
    db: Session = Depends(get_db), user: User = Depends(api_permission(Action.VERIFY_AUDIT_TRAIL))
) -> dict:
    """Recompute the entire hash chain. The check is recorded as an event."""
    result = audit_log_service.verify_and_record(db, user)
    return {
        "ok": result.ok,
        "events_checked": result.events_checked,
        "first_broken_seq": result.first_broken_seq,
        "detail": result.detail,
    }


@trail_router.get("/export")
def export_audit_trail(
    db: Session = Depends(get_db), user: User = Depends(api_permission(Action.EXPORT_AUDIT_TRAIL))
) -> Response:
    """The complete chain as one JSON file anyone can re-verify offline."""
    body = json.dumps(audit_log_service.export_full_trail(db, get_settings()), indent=2, sort_keys=True)
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    return Response(
        content=body,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="corvin-audit-trail-{stamp}.json"'},
    )


@trail_router.post("/checkpoint")
def audit_checkpoint(
    db: Session = Depends(get_db), user: User = Depends(api_permission(Action.ISSUE_CHECKPOINT))
) -> dict:
    """Sign the current end of the chain (Ed25519) and return the checkpoint,
    for a system that stores checkpoints outside Corvin's database. Each one
    issued is logged. 409 when AUDIT_SIGNING_KEY is not set or the chain does
    not verify."""
    try:
        return audit_log_service.issue_checkpoint(
            db, get_settings(), actor_label=user.display_label(), actor_id=user.id
        )
    except audit_log_service.CheckpointRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@trail_router.get("/retention")
def retention(
    config: CustomerConfig = Depends(get_customer_config),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.VIEW_AUDIT_TRAIL)),
) -> dict:
    """Records past their retention period, per record type (brief item H5).
    Listed for a person to erase; nothing is erased automatically."""
    return retention_service.serialize(retention_service.due(db, config))


@trail_router.post("/retention/webhook-payloads", status_code=202)
def request_payload_erasure(
    body: PayloadErasureIn,
    config: CustomerConfig = Depends(get_customer_config),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.ERASE_PERSONAL_DATA)),
) -> dict:
    """Ask for the quarantined webhook payloads past their retention period to
    be erased. Nothing is erased until a different person agrees: 202, with
    the check. 409 when no period is set or nothing is past it."""
    try:
        check = erasure_service.request_payload_erasure(db, config, actor=user, note=body.note)
    except erasure_service.ErasureInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except erasure_service.ErasureError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return serialize_approval(check)
