from __future__ import annotations

from datetime import datetime

from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column

from ..database import Base
from .types import UTCDateTime


class JobLease(Base):
    """Which process may run a scheduled job right now (brief item H3).

    A process takes the lease with a conditional update that only succeeds
    when the lease is free or has expired, so two instances never run the
    reminder or checkpoint job at the same time. last_completed_at is when
    a run last finished, shown on the dashboard so a stopped worker is seen.
    """

    __tablename__ = "job_leases"

    name: Mapped[str] = mapped_column(String(50), primary_key=True)
    holder: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    last_completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
