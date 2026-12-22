from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest
from dateutil.relativedelta import relativedelta

from app.clocks import compute_dora_clock, compute_gdpr_clock, compute_nis2_clock
from app.clocks.start_dates import MEMBER_STATE_TIMEZONES
from app.clocks.utils import is_overdue, to_local
from app.services.working_day_service import weekend_rule

UTC = UTC


def dl(clock, label):
    return next(d for d in clock.deadlines if d.label == label)


def test_dora_normal_case_four_hours_from_classification():
    awareness = datetime(2026, 1, 10, 8, 0, tzinfo=UTC)
    classification = datetime(2026, 1, 10, 9, 0, tzinfo=UTC)  # 1h after awareness
    clock = compute_dora_clock(awareness, classification)
    initial = dl(clock, "Initial notification")
    assert initial.due_at == datetime(2026, 1, 10, 13, 0, tzinfo=UTC)  # classification + 4h
    assert not clock.capped_by_24h_rule


def test_dora_24_hour_cap_kicks_in_when_classification_is_late():
    # Classification happens 21 hours after awareness, more than the spec's
    # "more than 20 hours" trigger point for the cap.
    awareness = datetime(2026, 1, 10, 8, 0, tzinfo=UTC)
    classification = awareness + timedelta(hours=21)
    clock = compute_dora_clock(awareness, classification)
    initial = dl(clock, "Initial notification")
    # Nominal would be classification + 4h = awareness + 25h, but the cap at
    # awareness + 24h must win.
    assert initial.due_at == awareness + timedelta(hours=24)
    assert clock.capped_by_24h_rule


def test_dora_intermediate_and_final_run_from_previous_report_not_awareness():
    awareness = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
    classification = datetime(2026, 1, 1, 1, 0, tzinfo=UTC)
    actual_initial_sent = datetime(2026, 1, 1, 5, 0, tzinfo=UTC)  # later than the 4h due date
    clock = compute_dora_clock(awareness, classification, initial_notification_sent_at=actual_initial_sent)
    intermediate = dl(clock, "Intermediate report")
    # 72h from the actual send time, not from awareness and not from the due date.
    assert intermediate.due_at == actual_initial_sent + timedelta(hours=72)
    assert not intermediate.provisional

    final = dl(clock, "Final report")
    # No intermediate report sent yet -> provisional, projected off the
    # intermediate deadline, one calendar month later.
    assert final.provisional
    assert final.due_at == intermediate.due_at + relativedelta(months=1)


def test_dora_final_report_uses_calendar_month_not_thirty_days():
    awareness = datetime(2026, 1, 30, 0, 0, tzinfo=UTC)
    classification = datetime(2026, 1, 30, 1, 0, tzinfo=UTC)
    initial_sent = datetime(2026, 1, 30, 2, 0, tzinfo=UTC)
    intermediate_sent = datetime(2026, 1, 31, 2, 0, tzinfo=UTC)
    clock = compute_dora_clock(
        awareness,
        classification,
        initial_notification_sent_at=initial_sent,
        intermediate_report_sent_at=intermediate_sent,
    )
    final = dl(clock, "Final report")
    # 31 Jan + 1 calendar month -> 28 Feb 2026 (not a leap year), never 2 Mar
    # (which a naive +30-days rule would produce).
    assert final.due_at.date().isoformat() == "2026-02-28"


def test_nis2_early_warning_and_notification_run_from_awareness():
    awareness = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
    clock = compute_nis2_clock(awareness)
    assert dl(clock, "Early warning").due_at == awareness + timedelta(hours=24)
    assert dl(clock, "Incident notification").due_at == awareness + timedelta(hours=72)


def test_nis2_final_report_is_provisional_until_the_notification_is_submitted():
    """NIS2 Article 23(4)(d): the final report is due one month after the
    submission of the incident notification, not one month after awareness.
    Until that submission is recorded, the date is projected from the
    notification's own deadline and marked provisional."""
    awareness = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
    final = dl(compute_nis2_clock(awareness), "Final report")
    assert final.provisional
    # (awareness + 72h) + 1 month: 4 April at 13:00 in Brussels, now on summer time
    assert final.due_at == datetime(2026, 4, 4, 11, 0, tzinfo=UTC)
    assert "provisional" in final.basis


def test_nis2_final_report_runs_from_the_submitted_incident_notification():
    awareness = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
    notified = datetime(2026, 3, 3, 9, 15, tzinfo=UTC)
    final = dl(compute_nis2_clock(awareness, incident_notification_sent_at=notified), "Final report")
    assert not final.provisional
    assert final.due_at == datetime(2026, 4, 3, 8, 15, tzinfo=UTC)  # 10:15 in Brussels, both days
    assert "Article 23(4)(d)" in final.basis


def test_gdpr_72_hour_clock_and_high_risk_flag():
    awareness = datetime(2026, 5, 1, 0, 0, tzinfo=UTC)
    clock = compute_gdpr_clock(awareness, high_risk_to_individuals=True)
    assert dl(clock, "Supervisory authority notification").due_at == awareness + timedelta(hours=72)
    assert clock.data_subject_notification_required is True


def test_backdated_awareness_shifts_every_clock_that_depends_on_it():
    original_awareness = datetime(2026, 6, 10, 9, 0, tzinfo=UTC)
    classification = datetime(2026, 6, 10, 9, 30, tzinfo=UTC)
    original_clock = compute_dora_clock(original_awareness, classification)

    # The analyst later finds awareness actually happened 22 hours earlier
    # and corrects the record. Classification is still within 24 hours of
    # awareness, so the 24-hour cap now governs and the deadline moves
    # earlier.
    corrected_awareness = original_awareness - timedelta(hours=22)
    corrected_clock = compute_dora_clock(corrected_awareness, classification)

    original_cap = dl(original_clock, "Initial notification")
    corrected_cap = dl(corrected_clock, "Initial notification")
    assert corrected_cap.due_at < original_cap.due_at
    assert corrected_cap.due_at == corrected_awareness + timedelta(hours=24)


def test_dora_classified_more_than_24h_after_awareness_gets_four_hours():
    """Delegated Regulation 2025/301 Article 5(2): an incident first
    classified as major more than 24 hours after awareness is notified
    within four hours of that classification. The 24-hour cap no longer
    applies, so the deadline is never one that has already passed."""
    awareness = datetime(2026, 1, 10, 8, 0, tzinfo=UTC)
    classification = awareness + timedelta(hours=30)
    clock = compute_dora_clock(awareness, classification)
    initial = dl(clock, "Initial notification")
    assert initial.due_at == classification + timedelta(hours=4)
    assert initial.due_at > classification
    assert clock.classified_after_24h and not clock.capped_by_24h_rule
    assert "Article 5(2)" in initial.basis


def test_backdating_awareness_past_24h_does_not_create_a_passed_initial_deadline():
    awareness = datetime(2026, 6, 10, 9, 0, tzinfo=UTC)
    classification = datetime(2026, 6, 10, 9, 30, tzinfo=UTC)
    corrected = compute_dora_clock(awareness - timedelta(days=2), classification)
    assert dl(corrected, "Initial notification").due_at == classification + timedelta(hours=4)


@pytest.mark.parametrize(
    ("hours_after_awareness", "expected_due_after_awareness", "late"),
    [
        (timedelta(hours=1), timedelta(hours=5), False),  # 4h from classification
        (timedelta(hours=21), timedelta(hours=24), False),  # the 24h cap wins
        (timedelta(hours=24), timedelta(hours=24), False),  # classified at the 24h mark: still within it
        (timedelta(hours=24, minutes=1), timedelta(hours=28, minutes=1), True),  # Article 5(2)
    ],
)
def test_dora_initial_deadline_around_the_24_hour_mark(
    hours_after_awareness, expected_due_after_awareness, late
):
    awareness = datetime(2026, 1, 10, 8, 0, tzinfo=UTC)
    clock = compute_dora_clock(awareness, awareness + hours_after_awareness)
    assert dl(clock, "Initial notification").due_at == awareness + expected_due_after_awareness
    assert clock.classified_after_24h is late


def test_backdated_awareness_can_produce_an_already_overdue_deadline():
    now = datetime(2026, 6, 10, 12, 0, tzinfo=UTC)
    backdated_awareness = now - timedelta(days=5)
    clock = compute_nis2_clock(backdated_awareness)
    early_warning = dl(clock, "Early warning")
    assert is_overdue(early_warning.due_at, now=now)


def test_dst_spring_forward_local_display_does_not_corrupt_utc_duration():
    # Europe/Brussels goes CET (+1) -> CEST (+2) at 02:00 local on the last
    # Sunday of March. Awareness just before the jump.
    awareness = datetime(2026, 3, 29, 0, 30, tzinfo=UTC)  # 01:30 CET local
    clock = compute_gdpr_clock(awareness)
    due = dl(clock, "Supervisory authority notification").due_at
    # The UTC duration must be exactly 72 hours regardless of the DST
    # transition that occurs inside the window.
    assert due - awareness == timedelta(hours=72)

    local_awareness = to_local(awareness, "Europe/Brussels")
    local_due = to_local(due, "Europe/Brussels")
    # Local wall-clock offsets differ (CET vs CEST) even though the
    # underlying UTC gap is fixed, proof the app must never do the +72h
    # arithmetic in local time.
    assert local_awareness.utcoffset() != local_due.utcoffset()
    assert local_awareness.tzinfo is not None and isinstance(
        local_due.tzinfo, type(ZoneInfo("Europe/Brussels"))
    )


def test_naive_timestamp_is_rejected_rather_than_silently_assumed_utc():
    import pytest

    naive = datetime(2026, 1, 1, 0, 0)
    with pytest.raises(ValueError):
        compute_gdpr_clock(naive)


# --- "one month" ends on the same date in the entity's country ----------------------------


def _local(zone: str, *moment: int) -> datetime:
    return datetime(*moment, tzinfo=ZoneInfo(zone))


@pytest.mark.parametrize(
    ("country", "zone", "sent", "due"),
    [
        # Late in the evening, over the change to summer time. Counted in UTC
        # this came out as Saturday 00:30, and the weekend rule made it Monday noon.
        ("FI", "Europe/Helsinki", (2026, 3, 10, 23, 30), (2026, 4, 10, 23, 30)),
        # Just after midnight on the 31st, which in UTC is still the 30th.
        ("FI", "Europe/Helsinki", (2027, 3, 31, 1, 30), (2027, 4, 30, 1, 30)),
        ("HU", "Europe/Budapest", (2028, 1, 30, 0, 54), (2028, 2, 29, 0, 54)),
        # Over the change to winter time it came out a day early.
        ("BE", "Europe/Brussels", (2026, 9, 29, 0, 37), (2026, 10, 29, 0, 37)),
    ],
)
def test_one_month_is_the_same_date_in_the_entitys_country(country, zone, sent, due):
    """Regulation 1182/71 Article 3(2)(c): a period in months ends with the
    last hour of the day that falls on the same date."""
    sent_at, due_at = _local(zone, *sent), _local(zone, *due)
    aware = sent_at - timedelta(days=2)
    dora = compute_dora_clock(
        aware,
        aware,
        sent_at,
        sent_at,
        weekend_rule(country, "credit_institution", False),
        member_state=country,
    )
    assert dora.deadlines[2].due_at == due_at
    assert dora.deadlines[2].original_due_at is None
    nis2 = compute_nis2_clock(aware, sent_at, detected_at=aware, member_state=country)
    assert nis2.deadlines[2].due_at == due_at


def test_no_final_report_is_shown_as_due_after_its_legal_day():
    """Every country, around midnight, on every day of two years."""
    for country, zone in MEMBER_STATE_TIMEZONES.items():
        for day in range(730):
            for hour, minute in ((0, 15), (23, 45)):
                sent_at = _local(zone, 2026, 1, 1, hour, minute) + timedelta(days=day)
                due = compute_nis2_clock(sent_at, sent_at, member_state=country).deadlines[2].due_at
                expected = sent_at.date() + relativedelta(months=1)
                assert due.astimezone(ZoneInfo(zone)).date() == expected, (country, sent_at)
