"""The time limits for reporting an operational incident in the UK (FCA SUP
15.14.18DD and 15.18.6R to 15.18.9R, PRA Regulatory Reporting 25.2 to 25.4),
checked against days counted by hand.
"""

from datetime import UTC, date, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from app.clocks import compute_uk_clock
from app.clocks import uk as uk_clocks
from app.services.working_day_service import uk_working_day

LONDON = ZoneInfo("Europe/London")
DETECTED = datetime(2027, 4, 13, 8, 0, tzinfo=UTC)  # a Tuesday
DECIDED = DETECTED + timedelta(hours=5)


def _clock(**changes):
    values = {"payment_services": False, "phased": True, "is_working_day": uk_working_day, **changes}
    return compute_uk_clock(values.pop("decided_at", DECIDED), values.pop("detected_at", DETECTED), **values)


def _end_of(day: date) -> datetime:
    return datetime(day.year, day.month, day.day, 23, 59, tzinfo=LONDON).astimezone(UTC)


# --- the first report -------------------------------------------------------------


def test_the_first_report_is_expected_within_24_hours_of_the_decision():
    [first] = _clock().deadlines
    assert first.label == "First report" and not first.provisional
    assert first.due_at == DECIDED + timedelta(hours=24)
    # What the FCA expects, not a limit in the rule, and the page says so.
    assert "24 hours" in first.basis and "expect" in first.basis
    assert "as soon as practicable" in first.basis and "SUP 15.18.7G" in first.basis


def test_payment_services_have_4_hours_from_detection():
    [first] = _clock(payment_services=True).deadlines
    assert first.due_at == DETECTED + timedelta(hours=4)
    assert "4 hours" in first.basis and "SUP 15.14.18DD" in first.basis
    # The same when it is found reportable only after that time has passed.
    late = _clock(payment_services=True, decided_at=DETECTED + timedelta(hours=30))
    assert late.deadlines[0].due_at == DETECTED + timedelta(hours=4)


# --- the final report -------------------------------------------------------------


@pytest.mark.parametrize(
    "resolved, thirtieth, sixtieth",
    [
        # Early May (3 May) and the spring bank holiday (31 May) do not count.
        (datetime(2027, 4, 14, 9, 0, tzinfo=UTC), date(2027, 5, 27), date(2027, 7, 9)),
        # Resolved on a Saturday: the first working day after it is Monday.
        (datetime(2027, 4, 17, 9, 0, tzinfo=UTC), date(2027, 6, 1), date(2027, 7, 14)),
        # A holiday in Northern Ireland only (12 July), and one in Scotland only
        # (2 August): "a bank holiday ... in any part of the United Kingdom".
        (datetime(2027, 6, 30, 9, 0, tzinfo=UTC), date(2027, 8, 13), date(2027, 9, 27)),
        # Resolved on one of them: the count starts the day after all the same.
        (datetime(2027, 7, 12, 9, 0, tzinfo=UTC), date(2027, 8, 24), date(2027, 10, 6)),
        # Christmas and Boxing Day fall on a weekend, so their days off are 27
        # and 28 December; New Year's Day 2028 is a Saturday, off on 3 January,
        # and Scotland's 2 January is then taken on the 4th.
        (datetime(2027, 12, 1, 9, 0, tzinfo=UTC), date(2028, 1, 18), date(2028, 2, 29)),
    ],
)
def test_the_final_report_is_due_30_working_days_after_the_day_it_was_resolved(resolved, thirtieth, sixtieth):
    final = _clock(resolved_at=resolved).deadlines[-1]
    assert final.label == "Final report"
    assert final.due_at == _end_of(thirtieth)
    assert f"{sixtieth.day} {sixtieth:%B %Y}" in final.basis and "60 working days" in final.basis
    assert "SUP 15.18.9R" in final.basis
    assert final.starts_at == resolved


def test_the_day_it_was_resolved_is_londons():
    # 23:30 UTC on 1 June is half past midnight on 2 June in London.
    late = _clock(resolved_at=datetime(2027, 6, 1, 23, 30, tzinfo=UTC)).deadlines[-1]
    noon = _clock(resolved_at=datetime(2027, 6, 2, 12, 0, tzinfo=UTC)).deadlines[-1]
    assert late.due_at == noon.due_at


def test_no_final_deadline_is_known_before_it_is_resolved():
    assert [d.label for d in _clock().deadlines] == ["First report"]


def test_the_short_report_is_sent_once():
    resolved = datetime(2027, 4, 14, 9, 0, tzinfo=UTC)
    assert [d.label for d in _clock(phased=False, resolved_at=resolved).deadlines] == ["First report"]


@pytest.mark.parametrize(
    "expected, due",
    [
        (date(2027, 6, 18), date(2027, 6, 18)),
        # The time it was resolved was corrected after the date was agreed:
        # never before the 30th working day, never after the 60th.
        (date(2027, 5, 3), date(2027, 5, 27)),
        (date(2027, 12, 24), date(2027, 7, 9)),
    ],
)
def test_a_later_date_for_the_final_report_stays_within_60_working_days(expected, due):
    resolved = datetime(2027, 4, 14, 9, 0, tzinfo=UTC)
    final = _clock(resolved_at=resolved, final_expected_on=expected).deadlines[-1]
    assert final.due_at == _end_of(due)
    if due == date(2027, 5, 27):
        assert final.adjustment is None and final.original_due_at is None
    else:
        assert final.original_due_at == _end_of(date(2027, 5, 27))
        # The form has no field for it, so the page says to tell the regulator.
        assert "why" in final.adjustment and "FG26/3" in final.adjustment


# --- the law it comes from ----------------------------------------------------------


def test_the_limits_start_on_18_march_2027():
    [limits] = uk_clocks.LIMITS
    assert limits.version == 1 and limits.applies_from == date(2027, 3, 18)
    for words in ("24 hours", "4 hours", "30 working days", "60"):
        assert words in limits.in_words


def test_an_incident_from_before_the_start_date_gets_the_first_limits():
    """Nobody has to report it, but the clock can be tried on it."""
    early = datetime(2026, 10, 5, 8, 0, tzinfo=UTC)
    [first] = _clock(detected_at=early, decided_at=early, payment_services=True).deadlines
    assert first.due_at == early + timedelta(hours=4)
