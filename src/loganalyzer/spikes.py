"""Find the moments when errors suddenly increased."""

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

MIN_LOG_MINUTES = 10  # with less history, "normal" is unknown
MIN_ERRORS = 10  # a minute with fewer errors is never a spike
MULTIPLE = 5  # how many times worse than a typical minute
MAX_GAP = timedelta(minutes=2)  # join spikes that are this close

MINUTE = timedelta(minutes=1)


@dataclass(frozen=True, slots=True)
class Spike:
    start: datetime
    end: datetime  # the minute after the last bad one
    errors: int
    peak: int  # errors in the worst minute
    normal: float  # average errors per minute outside every spike
    main_error: str
    main_error_count: int


def to_minute(moment: datetime) -> datetime:
    return moment.replace(second=0, microsecond=0)


def _median(counts: list[int], total_minutes: int) -> int:
    """Median errors per minute, where minutes not in counts had none.

    The median is used because a big spike barely changes it. An average
    would rise with the spike and could hide it.
    """
    position = total_minutes // 2 - (total_minutes - len(counts))
    return 0 if position < 0 else sorted(counts)[position]


def find_spikes(
    minutes: Mapping[datetime, Counter[str]], first: datetime, last: datetime
) -> list[Spike]:
    """`minutes` holds the error counts of each minute that had errors."""
    total_minutes = (to_minute(last) - to_minute(first)) // MINUTE + 1
    if not minutes or total_minutes < MIN_LOG_MINUTES:
        return []

    totals = {minute: errors.total() for minute, errors in minutes.items()}
    limit = max(MIN_ERRORS, MULTIPLE * _median(list(totals.values()), total_minutes))

    ranges: list[tuple[datetime, datetime]] = []
    for minute in sorted(totals):
        if totals[minute] < limit:
            continue
        if ranges and minute - ranges[-1][1] <= MAX_GAP:
            ranges[-1] = (ranges[-1][0], minute)
        else:
            ranges.append((minute, minute))

    found = []
    for start, end in ranges:
        combined: Counter[str] = Counter()
        peak = 0
        minute = start
        while minute <= end:
            combined.update(minutes.get(minute, {}))
            peak = max(peak, totals.get(minute, 0))
            minute += MINUTE
        found.append((start, end + MINUTE, combined, peak))

    spike_errors = sum(combined.total() for _, _, combined, _ in found)
    spike_minutes = sum((end - start) // MINUTE for start, end, _, _ in found)
    normal_minutes = total_minutes - spike_minutes
    normal_errors = sum(totals.values()) - spike_errors
    normal = normal_errors / normal_minutes if normal_minutes else 0.0

    spikes = []
    for start, end, combined, peak in found:
        main_error, count = combined.most_common(1)[0]
        spikes.append(Spike(start, end, combined.total(), peak, normal, main_error, count))
    return spikes
