import time

import pytest

from loganalyzer.grouping import fingerprint, full_message
from loganalyzer.parsers import parse_app


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("User 12 not found", "User <num> not found"),
        ("Order ORD-4821 failed after 2.5s", "Order ORD-<num> failed after <num>s"),
        ("GET /users/12/orders?page=3 -> 500", "GET /users/<num>/orders -> 500"),
        ("Lost 10.0.0.7:5432", "Lost <ip>:<num>"),
        ("Job 123e4567-e89b-12d3-a456-426614174000 died", "Job <uuid> died"),
        ("Bad commit 9f86d081884c", "Bad commit <id>"),
        ("Crash at 0x7ffe12", "Crash at <hex>"),
        ("Expired at 2026-12-27T14:05:01Z", "Expired at <time>"),
    ],
)
def test_changing_details_are_replaced(message, expected):
    assert fingerprint(message) == expected


@pytest.mark.parametrize(
    "message",
    [
        "Upstream returned status 502",
        "Upstream returned HTTP 502",
        "Process exited with code 1",
        "Cannot bind port 5432",
        "[Errno 111] Connection refused",
        "GET / -> 502",
        "python3 utf8 failed",
        "Is the server up?",
    ],
)
def test_meaningful_text_is_kept(message):
    assert fingerprint(message) == message


def test_different_status_codes_stay_in_different_groups():
    assert fingerprint("GET /a -> 500") != fingerprint("GET /a -> 502")


def test_exception_from_a_stack_trace_is_part_of_the_message():
    entry = parse_app("2026-12-27 14:05:01 ERROR Report failed", 1)
    assert full_message(entry) == "Report failed"
    entry.details = ["Traceback (most recent call last):", "  line 1", "KeyError: 'a'"]
    assert full_message(entry) == "Report failed | KeyError: 'a'"


@pytest.mark.parametrize("text", ["/", "a", "1", "1.", "?", "a?", "1-", "code "])
def test_very_long_messages_stay_fast(text):
    started = time.perf_counter()
    fingerprint(text * 50_000)
    assert time.perf_counter() - started < 1
