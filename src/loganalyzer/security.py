"""Find addresses that behave like an attacker.

Two patterns are recognized:
  - many failed logins in a short time (password guessing)
  - many different missing pages in a short time (scanning for private files)
"""

import re
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from loganalyzer.models import LogEntry

WINDOW = timedelta(minutes=5)
LOGIN_LIMIT = 10  # failed logins within WINDOW
SCAN_LIMIT = 6  # different missing pages within WINDOW

LOGIN_PATH = re.compile(r"log-?in|sign-?in|auth|session", re.IGNORECASE)


@dataclass(slots=True)
class IpActivity:
    """What one address did. Only the newest attempts are remembered, so an
    address with a million requests uses no more memory than a quiet one."""

    failed_logins: int = 0
    not_found: int = 0
    guessing: bool = False
    scanning: bool = False
    login_times: deque[datetime] = field(default_factory=lambda: deque(maxlen=LOGIN_LIMIT))
    missing_pages: deque[tuple[datetime, str]] = field(
        default_factory=lambda: deque(maxlen=SCAN_LIMIT)
    )

    @property
    def is_suspicious(self) -> bool:
        return self.guessing or self.scanning

    def add_failed_login(self, time: datetime) -> None:
        self.failed_logins += 1
        self.login_times.append(time)
        # If the oldest of the last 10 attempts is recent, all 10 were quick.
        if len(self.login_times) == LOGIN_LIMIT:
            self.guessing |= abs(time - self.login_times[0]) <= WINDOW

    def add_not_found(self, time: datetime, path: str) -> None:
        self.not_found += 1
        if any(path == known for _, known in self.missing_pages):
            return  # one broken link requested again and again is not a scan
        self.missing_pages.append((time, path))
        if len(self.missing_pages) == SCAN_LIMIT:
            self.scanning |= abs(time - self.missing_pages[0][0]) <= WINDOW


def record(activity: dict[str, IpActivity], entry: LogEntry) -> None:
    """Remember this request if it is a failed login or a missing page."""
    if entry.ip is None or entry.path is None:
        return
    path = entry.path.split("?", 1)[0]
    if entry.status in (401, 403) and LOGIN_PATH.search(path):
        activity.setdefault(entry.ip, IpActivity()).add_failed_login(entry.timestamp)
    elif entry.status == 404:
        activity.setdefault(entry.ip, IpActivity()).add_not_found(entry.timestamp, path)
