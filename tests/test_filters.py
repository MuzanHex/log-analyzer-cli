from datetime import datetime, timedelta, timezone

import pytest

from loganalyzer.filters import TimeRange, parse_since, parse_until


def at(hour, minute=0, day=27, offset=0):
    zone = timezone(timedelta(hours=offset))
    return datetime(2026, 12, day, hour, minute, tzinfo=zone)


def test_start_is_included_and_end_is_not():
    window = TimeRange(parse_since("2026-12-27 14:00"), parse_until("2026-12-27 15:00"))
    assert not window.contains(at(13, 59))
    assert window.contains(at(14, 0))
    assert window.contains(at(14, 59))
    assert not window.contains(at(15, 0))


def test_no_limits_keeps_everything():
    assert TimeRange().contains(at(0))


def test_date_alone_covers_the_whole_day():
    window = TimeRange(parse_since("2026-12-27"), parse_until("2026-12-27"))
    assert window.contains(at(0))
    assert window.contains(at(23, 59))
    assert not window.contains(at(0, day=28))


def test_limit_without_timezone_uses_the_timezone_of_the_log():
    window = TimeRange(since=parse_since("2026-12-27 14:00"))
    assert window.contains(at(14, offset=6))
    assert not window.contains(at(13, offset=6))


def test_limit_with_timezone_is_exact():
    window = TimeRange(since=parse_since("2026-12-27 14:00+00:00"))
    assert not window.contains(at(14, offset=6))  # 08:00 UTC
    assert window.contains(at(20, offset=6))  # 14:00 UTC


@pytest.mark.parametrize(
    ("since", "until", "expected"),
    [
        ("2026-12-27 15:00", "2026-12-27 14:00", True),
        ("2026-12-27 14:00", "2026-12-27 14:00", True),
        ("2026-12-27", "2026-12-27", False),
        ("2026-12-27 15:00Z", "2026-12-27 14:00", False),
    ],
)
def test_backwards_range(since, until, expected):
    assert TimeRange(parse_since(since), parse_until(until)).is_backwards is expected
