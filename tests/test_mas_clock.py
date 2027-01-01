"""The time limits of MAS's notices, all counted from discovering the
incident: 1 hour to phone, 24 hours for the initial report (MAS's guidance,
since February 2026) and 14 days for the final one.
"""

from datetime import UTC, date, datetime, timedelta

import pytest

from app.clocks import compute_mas_clock
from app.clocks.mas import CALL, FINAL, INITIAL, LIMITS

FOUND = datetime(2026, 10, 5, 8, 0, tzinfo=UTC)  # 16:00 in Singapore


def _clock(found=FOUND, **kwargs):
    return compute_mas_clock(found, notice="FSM-N05", **kwargs)


def _due(clock):
    return {d.label: d.due_at for d in clock.deadlines}


def test_the_hour_the_day_and_the_fortnight_run_from_discovery():
    assert _due(_clock()) == {
        CALL: FOUND + timedelta(hours=1),
        INITIAL: FOUND + timedelta(hours=24),
        FINAL: FOUND + timedelta(days=14),
    }
    assert all(d.starts_at == FOUND and not d.provisional for d in _clock().deadlines)


def test_each_deadline_names_its_source():
    call, initial, final = _clock().deadlines
    assert "FSM-N05, paragraph 7" in call.basis
    assert "FSM-N05, paragraph 8" in final.basis
    # The notice has no limit for the initial report, and the page says so.
    assert "MAS/TCRS/2025/08, paragraph 8" in initial.basis and "guidance" in initial.basis


def test_no_weekend_or_holiday_moves_one():
    friday_evening = datetime(2026, 12, 11, 15, 30, tzinfo=UTC)
    clock = _clock(friday_evening)
    assert _due(clock)[INITIAL] == friday_evening + timedelta(hours=24)  # a Saturday
    assert _due(clock)[FINAL] == datetime(2026, 12, 25, 15, 30, tzinfo=UTC)  # Christmas Day
    assert all(d.adjustment is None for d in clock.deadlines)


@pytest.mark.parametrize(
    ("found", "labels"),
    [
        # The circular counts from 1 February 2026, in Singapore's own time.
        (datetime(2026, 1, 31, 15, 59, tzinfo=UTC), [CALL, FINAL]),
        (datetime(2026, 1, 31, 16, 0, tzinfo=UTC), [CALL, INITIAL, FINAL]),
    ],
)
def test_the_initial_report_has_a_limit_since_february_2026(found, labels):
    assert [d.label for d in _clock(found).deadlines] == labels


def test_the_versions_start_when_the_law_does():
    assert [(v.version, v.applies_from) for v in LIMITS] == [(1, date(2024, 5, 10)), (2, date(2026, 2, 1))]


def test_a_later_day_that_mas_allowed():
    clock = _clock(allowed_on=date(2026, 10, 30))
    final = clock.deadlines[-1]
    assert final.due_at == datetime(2026, 10, 30, 15, 59, tzinfo=UTC)  # the end of that day in Singapore
    assert final.original_due_at == FOUND + timedelta(days=14)
    assert final.adjustment and "MAS allowed" in final.adjustment
    assert clock.final_due == date(2026, 10, 19)


def test_a_day_that_would_shorten_the_fortnight_changes_nothing():
    """Left from before the time of discovery was put later."""
    final = _clock(allowed_on=date(2026, 10, 10)).deadlines[-1]
    assert final.due_at == FOUND + timedelta(days=14) and final.adjustment is None
