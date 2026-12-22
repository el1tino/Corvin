"""What Corvin worked out for a spread of incidents before rules had start
dates (tests/fixtures/deadlines-on-record.json, written from commit 7e865d7).
test_start_dates.py checks that nothing in it changes. Not regenerated when
a law changes: a new version gets a later start date instead.

One correction since: a month was counted in UTC, so a final report whose
month crosses a change of clocks was an hour off the entity's own time. Those
14 values moved by that hour, and no other value changed."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.clocks import compute_dora_clock, compute_gdpr_clock, compute_nis2_clock

RECORD = Path(__file__).parent / "fixtures" / "deadlines-on-record.json"

# Before any of these laws, between them, and since.
AWARE = [
    datetime(2018, 1, 10, 9, tzinfo=UTC),
    datetime(2024, 10, 1, 9, tzinfo=UTC),
    datetime(2025, 1, 31, 9, tzinfo=UTC),
    datetime(2025, 3, 20, 9, tzinfo=UTC),
    datetime(2026, 12, 21, 9, tzinfo=UTC),
]


def _deadlines(clock) -> dict:
    return {
        "deadlines": [[d.label, d.due_at.isoformat(), d.basis, d.provisional] for d in clock.deadlines],
        "notice": getattr(clock, "notice", None),
    }


def current() -> dict:
    found = {}
    for aware in AWARE:
        day, hours = aware.date().isoformat(), timedelta(hours=1)
        dora = {
            "in time": (aware + 2 * hours,),
            "capped": (aware + 22 * hours,),
            "late": (aware + 30 * hours,),
            "sent": (aware + 2 * hours, aware + 5 * hours, aware + 60 * hours),
        }
        for name, times in dora.items():
            found[f"{day} dora {name}"] = _deadlines(compute_dora_clock(aware, *times))
        for country in ("FI", "DE", ""):
            clock = compute_nis2_clock(aware, detected_at=aware - 3 * hours, member_state=country)
            found[f"{day} nis2 {country or 'no country'}"] = _deadlines(clock)
        found[f"{day} gdpr"] = _deadlines(compute_gdpr_clock(aware))
    return found


def on_record() -> dict:
    return json.loads(RECORD.read_text(encoding="utf-8"))
