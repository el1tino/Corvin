"""One state change at a time per incident (brief item M8).

A double click, a retried request or two people on the same page can send
the same confirm, submit or close twice. The second request may have read
the incident before the first one committed, so a check on what it read
would pass and record the change a second time.

Everything that writes about an incident takes hold of it first, before
its first audit event. The order matters: the audit chain is held until
the transaction ends too, and two requests that took the two in opposite
orders would wait for each other until Postgres cancelled one.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import update
from sqlalchemy.orm import Session

from ..audit.content import IncidentErased
from ..models import CustomerConfig, Incident, IncidentStatus


class IncidentClosed(Exception):
    """A change to a closed incident. main.py answers it on every route: 409
    in the API, back to the incident page in the dashboard."""

    def __init__(self, incident_id: str):
        self.incident_id = incident_id
        super().__init__(
            "This incident is closed, so nothing was changed. A compliance or admin user can reopen it "
            "with a reason"
        )


class ChangedMeanwhile(Exception):
    """A form opened before someone else's change would undo it. main.py
    answers it: back to `at` on the incident page."""

    def __init__(self, incident_id: str, message: str, *, at: str):
        self.incident_id, self.at = incident_id, at
        super().__init__(message)


def version_of(*values: Any) -> str:
    """A short fingerprint of what a form shows. The form sends it back as
    `seen`, and the save compares it with what is stored by then."""
    return hashlib.sha256(json.dumps(values, sort_keys=True, default=str).encode()).hexdigest()[:16]


def hold(db: Session, incident_id: str) -> None:
    """Hold the incident's row until this transaction ends, then reload
    what the session read, so the checks that follow see what a request
    that committed first left behind.

    A no-op UPDATE takes the row lock (on SQLite, the database write lock),
    the same way the audit chain head is advanced. It sets a column that is
    not a key, so on Postgres rows that only point at the incident are not
    blocked. A second request waits here, then finds the change made.
    """
    db.flush()
    db.execute(update(Incident).where(Incident.id == incident_id).values(created_at=Incident.created_at))
    db.expire_all()


def hold_settings(db: Session) -> None:
    """The same for the settings, and for a check that is about no incident."""
    db.flush()
    db.execute(update(CustomerConfig).values(entity_name=CustomerConfig.entity_name))
    db.expire_all()


def hold_open(db: Session, incident: Incident) -> None:
    """hold(), then refuse a closed or erased incident. For whatever changes
    what an incident says: its facts, times, classification or profile."""
    hold(db, incident.id)
    if incident.erased_at is not None:
        raise IncidentErased(f"Incident {incident.id} was erased")
    if incident.status is IncidentStatus.CLOSED:
        raise IncidentClosed(incident.id)
