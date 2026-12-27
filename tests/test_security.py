from datetime import datetime, timedelta, timezone

import pytest

from loganalyzer.analyzer import analyze
from loganalyzer.models import LogEntry

START = datetime(2026, 12, 27, 14, 0, tzinfo=timezone.utc)


def request(second, path, status, ip="203.0.113.66"):
    time = START + timedelta(seconds=second)
    return LogEntry(1, time, "WARNING", "x", ip=ip, method="GET", path=path, status=status)


def suspicious(entries):
    return dict(analyze(entries).suspicious_ips())


@pytest.mark.parametrize("path", ["/login", "/api/auth?x=1", "/wp-login.php", "/sign-in"])
def test_fast_failed_logins(path):
    found = suspicious(request(n, path, 401) for n in range(10))
    assert found["203.0.113.66"].guessing
    assert found["203.0.113.66"].failed_logins == 10


@pytest.mark.parametrize(
    "entries",
    [
        [request(n, "/login", 401) for n in range(9)],  # too few
        [request(n * 60, "/login", 401) for n in range(50)],  # too slow
        [request(n, "/login", 200) for n in range(50)],  # successful
        [request(n, "/api/orders", 401) for n in range(50)],  # not a login page
        [request(n, "/login", 401, ip=f"192.0.2.{n}") for n in range(50)],  # many people
    ],
)
def test_normal_logins_are_not_flagged(entries):
    assert suspicious(entries) == {}


def test_a_fast_burst_is_found_inside_slow_attempts():
    slow = [request(n * 600, "/login", 401) for n in range(20)]
    burst = [request(20_000 + n, "/login", 401) for n in range(10)]
    after = [request(90_000 + n * 600, "/login", 401) for n in range(20)]
    assert suspicious(slow + burst + after)["203.0.113.66"].guessing


def test_scan_needs_different_pages():
    scan = suspicious(request(n, f"/secret{n}", 404) for n in range(6))
    assert scan["203.0.113.66"].scanning
    assert suspicious(request(n, "/favicon.ico", 404) for n in range(50)) == {}
    assert suspicious(request(n, f"/a?x={n}", 404) for n in range(50)) == {}
    assert suspicious(request(n * 600, f"/secret{n}", 404) for n in range(20)) == {}


def test_most_active_address_comes_first():
    entries = [request(n, "/login", 401, ip="192.0.2.1") for n in range(10)]
    entries += [request(n, "/login", 401, ip="192.0.2.2") for n in range(20)]
    assert [ip for ip, _ in analyze(entries).suspicious_ips()] == ["192.0.2.2", "192.0.2.1"]
