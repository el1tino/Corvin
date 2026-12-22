"""Leases for scheduled jobs (brief item H3): at most one process runs the
reminder or checkpoint job at a time, however many web processes and
workers are started.

A lease is a row per job. Taking it is one conditional UPDATE that only
matches when the lease has expired or is already ours, so of two processes
racing for it exactly one sees a changed row. A lease expires on its own,
so a process that dies holding it blocks the job only until then. One that
lasts far longer than the job ever asks for was taken while the clock was
ahead, and counts as expired. Leases run on the real clock, whatever time a
test passes to the job itself.
"""

from __future__ import annotations

import os
import socket
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import or_, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..database import rows_changed
from ..models import JobLease

REMINDERS = "reminders"
AUDIT_CHECKPOINT = "audit_checkpoint"
REPEAT_CHECK = "repeat_check"

# This process, as a lease holder.
HOLDER = f"{socket.gethostname()[:60]}:{os.getpid()}:{uuid.uuid4().hex[:8]}"

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def acquire(
    db: Session, name: str, ttl: timedelta, *, holder: str = HOLDER, now: datetime | None = None
) -> bool:
    """Take the lease for `ttl`; False while another process holds it."""
    now = now or datetime.now(UTC)
    if db.get(JobLease, name) is None:
        try:
            db.add(JobLease(name=name, holder="", expires_at=_EPOCH))
            db.commit()
        except IntegrityError:
            db.rollback()  # another process created it first
    result = db.execute(
        update(JobLease)
        .where(
            JobLease.name == name,
            or_(JobLease.expires_at <= now, JobLease.expires_at > now + 2 * ttl, JobLease.holder == holder),
        )
        .values(holder=holder, expires_at=now + ttl)
        .execution_options(synchronize_session=False)
    )
    db.commit()
    return rows_changed(result) == 1


def release(
    db: Session, name: str, *, completed: bool, holder: str = HOLDER, now: datetime | None = None
) -> None:
    """Give the lease back; `completed` records that the run finished."""
    now = now or datetime.now(UTC)
    values: dict = {"expires_at": now}
    if completed:
        values["last_completed_at"] = now
    db.execute(
        update(JobLease)
        .where(JobLease.name == name, JobLease.holder == holder)
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    db.commit()


def last_completed(db: Session, name: str) -> datetime | None:
    lease = db.get(JobLease, name)
    if lease is not None:
        db.refresh(lease)
    return lease.last_completed_at if lease else None
