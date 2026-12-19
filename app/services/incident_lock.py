"""One state change at a time per incident (brief item M8).

A double click, a retried request or two people on the same page can send
the same confirm, submit or close twice. The second request may have read
the incident before the first one committed, so a check on what it read
would pass and record the change a second time.
"""

from __future__ import annotations

from sqlalchemy import update
from sqlalchemy.orm import Session

from ..models import Incident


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
