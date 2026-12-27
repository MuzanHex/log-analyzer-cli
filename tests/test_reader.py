import gzip

import pytest

from loganalyzer.models import LogEntry, MalformedLine
from loganalyzer.reader import (
    MAX_DETAIL_LINES,
    UnknownFormatError,
    detect_and_restore,
    detect_format,
    open_log,
    parse_lines,
)

APP = "2026-12-27 14:05:01 ERROR Failed"
ACCESS = '192.0.2.1 - - [27/Dec/2026:14:05:01 +0000] "GET / HTTP/1.1" 200 5'
JSON = '{"ts": "2026-12-27T14:05:01Z", "level": "info", "msg": "ok"}'


@pytest.mark.parametrize(
    ("line", "expected"), [(APP, "app"), (ACCESS, "access"), (JSON, "json")]
)
def test_detects_format_even_with_bad_lines(line, expected):
    assert detect_format(["garbage\n", line + "\n"]) == expected


@pytest.mark.parametrize("lines", [[], ["hello", "world"]])
def test_unknown_format(lines):
    with pytest.raises(UnknownFormatError):
        detect_format(lines)


def test_detection_does_not_lose_lines():
    lines = [f"{APP} {number}" for number in range(200)]
    name, restored = detect_and_restore(lines)
    assert name == "app"
    assert list(restored) == lines


def test_bad_lines_are_reported_in_order_and_blank_lines_skipped():
    results = list(parse_lines([APP, "", "garbage", APP], "app"))
    assert [type(item) for item in results] == [LogEntry, MalformedLine, LogEntry]
    assert [item.line_number for item in results] == [1, 3, 4]
    assert results[1].raw == "garbage"


def test_stack_trace_is_attached_to_its_entry():
    trace = [
        "Traceback (most recent call last):",
        '  File "app.py", line 1, in run',
        "ValueError: bad input",
    ]
    results = list(parse_lines([APP, *trace, APP], "app"))
    assert len(results) == 2
    assert results[0].details == trace
    assert results[1].details == []


def test_stack_trace_without_an_entry_is_malformed():
    results = list(parse_lines(["  File app.py", APP], "app"))
    assert isinstance(results[0], MalformedLine)


def test_stack_trace_length_is_limited():
    (entry,) = parse_lines([APP, *["  frame"] * (MAX_DETAIL_LINES + 50)], "app")
    assert len(entry.details) == MAX_DETAIL_LINES


def test_reads_gzip_and_survives_invalid_bytes(tmp_path):
    path = tmp_path / "app.log.gz"
    path.write_bytes(gzip.compress(APP.encode() + b" \xff\n"))
    with open_log(str(path)) as lines:
        (entry,) = parse_lines(lines, "app")
    assert entry.message == "Failed \ufffd"
