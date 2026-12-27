"""Divide the log into equal time steps, for the chart."""

from collections import Counter
from collections.abc import Mapping
from datetime import datetime, timedelta

MAX_STEPS = 120  # more columns than this are too thin to read
DAY = 24 * 60
STEP_MINUTES = [1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, DAY]


def choose_step(minutes: int) -> timedelta:
    """Pick the smallest tidy step that keeps the chart readable."""
    for step in STEP_MINUTES:
        if minutes <= step * (MAX_STEPS - 1):
            return timedelta(minutes=step)
    days = -(-minutes // (DAY * (MAX_STEPS - 1)))  # divide and round up
    return timedelta(days=days)


def errors_over_time(
    minutes: Mapping[datetime, Counter[str]], first: datetime, last: datetime
) -> tuple[timedelta, list[tuple[datetime, int]]]:
    """Return the step length and the number of errors in each step."""
    step = choose_step((last - first) // timedelta(minutes=1) + 1)
    midnight = first.replace(hour=0, minute=0, second=0, microsecond=0)
    start = midnight + (first - midnight) // step * step

    counts = [0] * ((last - start) // step + 1)
    for minute, errors in minutes.items():
        # max: the minute that contains `first` can begin just before `start`
        # when timezones with odd offsets are mixed.
        counts[max(0, (minute - start) // step)] += errors.total()
    return step, [(start + step * index, count) for index, count in enumerate(counts)]
