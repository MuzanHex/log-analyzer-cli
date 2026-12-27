"""Count what happened in a log.

This module only calculates. It prints nothing, so the same result can be
shown in the terminal or exported to a file.
"""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime

from loganalyzer.filters import TimeRange
from loganalyzer.grouping import fingerprint, full_message
from loganalyzer.models import LogEntry, MalformedLine
from loganalyzer.security import IpActivity, record
from loganalyzer.spikes import Spike, find_spikes, to_minute

ERROR_LEVELS = {"ERROR", "CRITICAL"}


@dataclass(slots=True)
class EndpointStats:
    requests: int = 0
    failed: int = 0  # status 400 or higher


@dataclass(slots=True)
class ErrorStats:
    """How often one group of similar errors appeared, and when."""

    example: str  # the first real message in the group
    count: int
    first_seen: datetime
    last_seen: datetime


@dataclass
class Analysis:
    """Everything learned from one log file."""

    entries: int = 0
    filtered_out: int = 0
    first_time: datetime | None = None
    last_time: datetime | None = None
    levels: Counter[str] = field(default_factory=Counter)
    statuses: Counter[int] = field(default_factory=Counter)
    endpoints: dict[str, EndpointStats] = field(default_factory=dict)
    errors: dict[str, ErrorStats] = field(default_factory=dict)  # by group
    error_minutes: dict[datetime, Counter[str]] = field(default_factory=dict)
    ip_activity: dict[str, IpActivity] = field(default_factory=dict)
    malformed: int = 0
    malformed_examples: list[MalformedLine] = field(default_factory=list)

    def add(self, entry: LogEntry) -> None:
        self.entries += 1
        self.levels[entry.level] += 1

        # Lines can be slightly out of order, so compare instead of assuming
        # that the first line is the oldest.
        time = entry.timestamp
        if self.first_time is None or time < self.first_time:
            self.first_time = time
        if self.last_time is None or time > self.last_time:
            self.last_time = time

        if entry.status is not None:
            self.statuses[entry.status] += 1
            if entry.path is not None:
                stats = self.endpoints.setdefault(endpoint_name(entry), EndpointStats())
                stats.requests += 1
                stats.failed += entry.status >= 400

        record(self.ip_activity, entry)
        if entry.level in ERROR_LEVELS:
            self._add_error(entry)

    def _add_error(self, entry: LogEntry) -> None:
        message = full_message(entry)
        group = fingerprint(message)
        minute = to_minute(entry.timestamp)
        self.error_minutes.setdefault(minute, Counter())[group] += 1

        stats = self.errors.get(group)
        if stats is None:
            self.errors[group] = ErrorStats(message, 1, entry.timestamp, entry.timestamp)
            return
        stats.count += 1
        stats.first_seen = min(stats.first_seen, entry.timestamp)
        stats.last_seen = max(stats.last_seen, entry.timestamp)

    @property
    def error_total(self) -> int:
        return sum(self.levels[level] for level in ERROR_LEVELS)

    def status_classes(self) -> dict[str, int]:
        """Group statuses by first digit: {'2xx': 90, '5xx': 10}."""
        classes: Counter[str] = Counter()
        for status, count in self.statuses.items():
            classes[f"{status // 100}xx"] += count
        return dict(sorted(classes.items()))

    def top_endpoints(self, limit: int | None) -> list[tuple[str, EndpointStats]]:
        """The most requested endpoints. A limit of None returns all."""
        ranked = sorted(self.endpoints.items(), key=lambda pair: (-pair[1].requests, pair[0]))
        return ranked[:limit]

    def top_errors(self, limit: int | None) -> list[tuple[str, ErrorStats]]:
        """The most common error groups. A limit of None returns all."""
        ranked = sorted(self.errors.items(), key=lambda pair: (-pair[1].count, pair[0]))
        return ranked[:limit]

    def spikes(self) -> list[Spike]:
        if self.first_time is None or self.last_time is None:
            return []
        return find_spikes(self.error_minutes, self.first_time, self.last_time)

    def suspicious_ips(self) -> list[tuple[str, IpActivity]]:
        """Suspicious addresses, the most active first."""
        found = [pair for pair in self.ip_activity.items() if pair[1].is_suspicious]
        return sorted(found, key=lambda pair: -(pair[1].failed_logins + pair[1].not_found))


def endpoint_name(entry: LogEntry) -> str:
    """Build a name like 'GET /search', without the ?query part."""
    path = entry.path.split("?", 1)[0]
    return f"{entry.method} {path}" if entry.method else path


def analyze(
    items: Iterable[LogEntry | MalformedLine],
    time_range: TimeRange = TimeRange(),
    max_malformed_examples: int = 5,
) -> Analysis:
    """Read every item once and return the totals."""
    result = Analysis()
    for item in items:
        if isinstance(item, MalformedLine):
            # A malformed line has no known time, so the filter cannot apply.
            result.malformed += 1
            if len(result.malformed_examples) < max_malformed_examples:
                result.malformed_examples.append(item)
        elif time_range.contains(item.timestamp):
            result.add(item)
        else:
            result.filtered_out += 1
    return result
