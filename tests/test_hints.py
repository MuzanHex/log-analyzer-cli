from datetime import datetime, timedelta, timezone

import pytest

from loganalyzer.analyzer import analyze
from loganalyzer.hints import build_hints
from loganalyzer.models import LogEntry

START = datetime(2026, 12, 27, 14, 0, tzinfo=timezone.utc)


def entry(message="x", level="ERROR", minute=0, status=None):
    return LogEntry(1, START + timedelta(minutes=minute), level, message, status=status)


def problems(entries):
    return [hint.problem for hint in build_hints(analyze(entries))]


def test_healthy_log_has_no_hints():
    assert problems([entry("ok", "INFO", status=200)] * 100) == []


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("write failed: No space left on device", "disk is full"),
        ("java.lang.OutOfMemoryError", "ran out of memory"),
        ("FATAL: too many connections", "connection limit"),
        ("connect ECONNREFUSED 127.0.0.1:5432", "Nothing was listening"),
        ("Request timed out", "too slow to answer"),
        ("open: Permission denied", "not allowed"),
        ("SSL error: certificate has expired", "certificate was rejected"),
        ("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed", "certificate was rejected"),
    ],
)
def test_message_hints(message, expected):
    (problem,) = problems([entry(message)])
    assert expected in problem


def test_only_errors_give_message_hints():
    assert problems([entry("Session timeout set to 30", "INFO")]) == []


def test_status_hint_needs_enough_responses_and_shows_evidence():
    assert problems([entry(status=502)] * 4) == []
    entries = [entry(status=502)] * 3 + [entry(status=504)] * 2
    (hint,) = build_hints(analyze(entries))
    assert hint.evidence == "3 x status 502, 2 x status 504"


def test_spike_hint_comes_first():
    entries = [entry("ok", "INFO"), entry("ok", "INFO", minute=30)]
    entries += [entry("Request timeout", minute=10)] * 20
    assert problems(entries)[0] == "Errors increased suddenly"
