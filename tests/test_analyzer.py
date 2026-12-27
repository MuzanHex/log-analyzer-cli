from datetime import datetime, timedelta, timezone

from loganalyzer.analyzer import analyze
from loganalyzer.filters import TimeRange
from loganalyzer.models import LogEntry, MalformedLine

START = datetime(2026, 12, 27, 14, 0, tzinfo=timezone.utc)


def entry(minute=0, level="INFO", message="ok", **fields):
    return LogEntry(1, START + timedelta(minutes=minute), level, message, **fields)


def web(path, status, method="GET", minute=0):
    level = "ERROR" if status >= 500 else "INFO"
    return entry(minute, level, f"{method} {path}", method=method, path=path, status=status)


def test_empty_log():
    result = analyze([])
    assert (result.entries, result.error_total, result.first_time) == (0, 0, None)


def test_status_counts_and_classes():
    result = analyze([web("/", 200), web("/", 201), web("/", 404), web("/", 502)])
    assert result.statuses == {200: 1, 201: 1, 404: 1, 502: 1}
    assert result.status_classes() == {"2xx": 2, "4xx": 1, "5xx": 1}


def test_endpoints_ignore_the_query_but_separate_methods():
    result = analyze(
        [web("/a?x=1", 200), web("/a?x=2", 404), web("/a", 200, method="POST")]
    )
    ranked = [(name, s.requests, s.failed) for name, s in result.top_endpoints(10)]
    assert ranked == [("GET /a", 2, 1), ("POST /a", 1, 0)]


def test_request_without_a_path_counts_only_as_a_status():
    result = analyze([entry(status=400)])
    assert result.statuses == {400: 1}
    assert result.endpoints == {}


def test_top_limit_and_ties_have_a_stable_order():
    result = analyze([web("/c", 200), web("/b", 200), web("/a", 200)])
    assert [name for name, _ in result.top_endpoints(2)] == ["GET /a", "GET /b"]


def test_duplicate_errors_are_counted_with_first_and_last_time():
    result = analyze(
        [
            entry(5, "ERROR", "Lost database"),
            entry(1, "ERROR", "Lost database"),  # out of order on purpose
            entry(9, "CRITICAL", "Lost database"),
            entry(2, "ERROR", "Other"),
            entry(3, "WARNING", "Lost database"),
        ]
    )
    message, stats = result.top_errors(1)[0]
    assert (message, stats.count) == ("Lost database", 3)
    assert stats.first_seen == START + timedelta(minutes=1)
    assert stats.last_seen == START + timedelta(minutes=9)
    assert result.error_total == 4


def test_filter_skips_entries_but_not_malformed_lines():
    items = [entry(0), MalformedLine(2, "bad", "reason"), entry(30)]
    result = analyze(items, TimeRange(since=START + timedelta(minutes=10)))
    assert (result.entries, result.filtered_out, result.malformed) == (1, 1, 1)


def test_malformed_examples_are_limited():
    items = [MalformedLine(number, "bad", "reason") for number in range(10)]
    result = analyze(items, max_malformed_examples=3)
    assert (result.malformed, len(result.malformed_examples)) == (10, 3)
