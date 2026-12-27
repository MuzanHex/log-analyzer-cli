from collections import Counter
from datetime import datetime, timedelta, timezone

from loganalyzer.spikes import find_spikes

START = datetime(2026, 12, 27, 14, 0, tzinfo=timezone.utc)


def at(minute):
    return START + timedelta(minutes=minute)


def spikes(per_minute, length=60):
    minutes = {at(minute): Counter({"boom": count}) for minute, count in per_minute.items()}
    return find_spikes(minutes, START, at(length - 1))


def test_finds_a_spike():
    (spike,) = spikes({3: 1, 20: 15, 21: 30, 22: 15, 40: 2})
    assert (spike.start, spike.end) == (at(20), at(23))
    assert (spike.errors, spike.peak) == (60, 30)
    assert spike.normal == 3 / 57
    assert (spike.main_error, spike.main_error_count) == ("boom", 60)


def test_no_errors():
    assert spikes({}) == []


def test_a_steady_error_rate_is_not_a_spike():
    assert spikes({minute: 50 for minute in range(60)}) == []


def test_spike_above_a_steady_error_rate():
    counts = {minute: 10 for minute in range(60)} | {30: 50}
    (spike,) = spikes(counts)
    assert (spike.start, spike.normal) == (at(30), 10)


def test_a_few_errors_are_not_a_spike():
    assert spikes({20: 9}) == []
    assert len(spikes({20: 10})) == 1


def test_short_logs_are_not_judged():
    assert spikes({5: 100}, length=9) == []
    assert len(spikes({5: 100}, length=10)) == 1


def test_close_spikes_are_joined_and_distant_ones_are_not():
    (joined,) = spikes({20: 20, 21: 1, 22: 20})
    assert joined.errors == 41
    assert len(spikes({20: 20, 23: 20})) == 2


def test_one_wrong_date_does_not_make_it_slow():
    minutes = {START: Counter(x=1), at(5): Counter(x=20)}
    (spike,) = find_spikes(minutes, START.replace(year=1970), at(30))
    assert spike.start == at(5)
