from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class AuditEventRecord:
    """A DB-independent view of one audit event, used for hashing/verification/export."""

    id: str
    seq: int
    event_type: str
    created_at: datetime
    incident_id: str | None
    actor_id: str | None
    actor_label: str
    summary: str
    payload: dict[str, Any]
    prev_hash: str
    hash: str
    # 1 for events written before format 2 (no salt, no body hash); see hashing.py.
    hash_version: int = 1
    salt: str | None = None
    body_hash: str | None = None
    # Named from format 3 on; None for formats 1 and 2, which are SHA-256 by definition.
    hash_alg: str | None = None
    # Format 4: the keyed hash of content kept out of the event (brief item H5).
    content_mac: str | None = None
