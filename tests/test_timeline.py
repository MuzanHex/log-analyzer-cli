from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest

from loganalyzer.timeline import MAX_STEPS, errors_over_time

START = datetime(2026, 12, 27, 14, 3, 20, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    "length",
    [
        timedelta(0),
        timedelta(hours=2),
        timedelta(hours=23),
        timedelta(days=45),
        timedelta(days=20_000),
    ],
)
def test_chart_size_is_limited_and_no_error_is_lost(length):
    end = START + length
    minutes = {START.replace(second=0): Counter(a=2), end.replace(second=0): Counter(a=1, b=1)}
    _, points = errors_over_time(minutes, START, end)
    assert len(points) <= MAX_STEPS
    expected = 2 if length == timedelta(0) else 4
    assert sum(count for _, count in points) == expected
    assert points[0][0] <= START
    assert points[-1][0] <= end


def test_steps_start_at_tidy_times():
    step, points = errors_over_time({}, START, START + timedelta(hours=8))
    assert step == timedelta(minutes=5)
    assert points[0][0] == START.replace(minute=0, second=0)
