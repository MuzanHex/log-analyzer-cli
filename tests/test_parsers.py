from datetime import datetime, timedelta, timezone

import pytest

from loganalyzer.parsers import ParseError, parse_access, parse_app, parse_json

ACCESS = '192.0.2.10 - - [27/Dec/2026:14:05:01 +0000] "GET /home?a=1 HTTP/1.1" 200 512'


def test_access_line_fields():
    entry = parse_access(ACCESS + ' "-" "curl/8.0"', 7)
    assert entry.line_number == 7
    assert entry.timestamp == datetime(2026, 12, 27, 14, 5, 1, tzinfo=timezone.utc)
    assert (entry.ip, entry.method, entry.path) == ("192.0.2.10", "GET", "/home?a=1")
    assert (entry.status, entry.size) == (200, 512)


def test_access_line_without_referrer_and_agent():
    assert parse_access(ACCESS, 1).status == 200


def test_access_keeps_original_timezone():
    entry = parse_access(ACCESS.replace("+0000", "+0600"), 1)
    assert entry.timestamp.utcoffset() == timedelta(hours=6)


@pytest.mark.parametrize(
    ("status", "level"),
    [(200, "INFO"), (301, "INFO"), (404, "WARNING"), (500, "ERROR"), (502, "ERROR")],
)
def test_access_level_comes_from_status(status, level):
    assert parse_access(ACCESS.replace(" 200 ", f" {status} "), 1).level == level


@pytest.mark.parametrize("request_text", ["-", "", r"\x16\x03\x01", r"GET /\"x\" y z"])
def test_access_keeps_requests_that_are_not_real_http(request_text):
    line = ACCESS.replace("GET /home?a=1 HTTP/1.1", request_text)
    entry = parse_access(line.replace(" 200 512", " 400 -"), 1)
    assert (entry.status, entry.path, entry.size) == (400, None, None)


@pytest.mark.parametrize(
    "line",
    [
        "hello",
        ACCESS[:40],
        ACCESS.replace(" 200 ", " 999 "),
        ACCESS.replace("27/Dec", "32/Dec"),
    ],
)
def test_access_rejects_bad_lines(line):
    with pytest.raises(ParseError):
        parse_access(line, 1)


@pytest.mark.parametrize(
    ("line", "level", "message"),
    [
        ("2026-12-27 14:05:01,123 ERROR [db] Lost", "ERROR", "[db] Lost"),
        ("2026-12-27T14:05:01Z warn Slow", "WARNING", "Slow"),
        ("[2026-12-27 14:05:01] [FATAL] Stopped", "CRITICAL", "Stopped"),
        ("2026-12-27 14:05:01+06:00 INFO: Ready", "INFO", "Ready"),
    ],
)
def test_app_line_styles(line, level, message):
    entry = parse_app(line, 1)
    assert (entry.level, entry.message) == (level, message)
    assert entry.timestamp.tzinfo is not None


@pytest.mark.parametrize(
    "line",
    [
        "no time here",
        "2026-13-45 14:05:01 ERROR Bad date",
        "2026-12-27 14:05:01 BANANA Unknown level",
        "2026-12-27 14:05:01 ERROR",
    ],
)
def test_app_rejects_bad_lines(line):
    with pytest.raises(ParseError):
        parse_app(line, 1)


@pytest.mark.parametrize(
    "time", ['"2026-12-27T14:05:01Z"', "1798380301", "1798380301000"]
)
def test_json_time_styles(time):
    entry = parse_json(f'{{"ts": {time}, "level": "info", "msg": "ok"}}', 1)
    assert entry.timestamp == datetime(2026, 12, 27, 14, 5, 1, tzinfo=timezone.utc)


def test_json_level_can_come_from_status():
    line = '{"time": "2026-12-27T14:05:01Z", "message": "x", "status": "503"}'
    entry = parse_json(line, 1)
    assert (entry.level, entry.status) == ("ERROR", 503)


@pytest.mark.parametrize(
    "line",
    [
        "{broken",
        "[1, 2]",
        "{}",
        '{"ts": true, "level": "info", "msg": "x"}',
        '{"ts": NaN, "level": "info", "msg": "x"}',
        '{"ts": 1' + "0" * 400 + ', "level": "info", "msg": "x"}',
        '{"ts": "2026-12-27T14:05:01Z", "msg": "no level"}',
        '{"ts": "2026-12-27T14:05:01Z", "level": "info"}',
    ],
)
def test_json_rejects_bad_lines(line):
    with pytest.raises(ParseError):
        parse_json(line, 1)
