from __future__ import annotations

import json
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..audit.service import export_incident_trail
from ..auth.deps import get_current_user, require_compliance
from ..database import get_db
from ..models import Incident, User
from ..services import audit_log_service
from .deps import get_incident_or_404

router = APIRouter(prefix="/api/incidents/{incident_id}/audit", tags=["audit"])


@router.get("")
def get_audit_trail(
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    return export_incident_trail(db, incident.id)


@router.get("/export")
def download_audit_trail(
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Response:
    """A single machine-verifiable JSON file for this incident's full audit
    trail (build spec: export as human-readable timeline plus a
    machine-verifiable file. This endpoint serves both in one document,
    since the timeline is itself derived from the verifiable event list).
    """
    export = export_incident_trail(db, incident.id)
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
    user: User = Depends(require_compliance),
) -> list[dict]:
    """Every audit event, newest first, including those that belong to no
    incident (accounts, settings). The total is in X-Total-Count."""
    kind = audit_log_service.normalize_kind(kind)
    response.headers["X-Total-Count"] = str(audit_log_service.count_events(db, kind, q))
    events = audit_log_service.list_events(db, kind, q, limit=limit, offset=offset)
    return [audit_log_service.serialize_event(e) for e in events]


@trail_router.post("/verify")
def verify_audit_trail(db: Session = Depends(get_db), user: User = Depends(require_compliance)) -> dict:
    """Recompute the entire hash chain. The check is recorded as an event."""
    result = audit_log_service.verify_and_record(db, user)
    return {
        "ok": result.ok,
        "events_checked": result.events_checked,
        "first_broken_seq": result.first_broken_seq,
        "detail": result.detail,
    }


@trail_router.get("/export")
def export_audit_trail(db: Session = Depends(get_db), user: User = Depends(require_compliance)) -> Response:
    """The complete chain as one JSON file anyone can re-verify offline."""
    body = json.dumps(audit_log_service.export_full_trail(db), indent=2, sort_keys=True)
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    return Response(
        content=body,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="corvin-audit-trail-{stamp}.json"'},
    )
