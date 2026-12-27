"""Keep only the entries inside a time range."""

from dataclasses import dataclass
from datetime import date, datetime, timedelta


def parse_since(text: str) -> datetime:
    """Read a start time. A date alone means the start of that day."""
    return datetime.fromisoformat(text)


def parse_until(text: str) -> datetime:
    """Read an end time. A date alone includes that whole day."""
    try:
        day = date.fromisoformat(text)
    except ValueError:
        return datetime.fromisoformat(text)
    return datetime.combine(day, datetime.min.time()) + timedelta(days=1)


def _is_before(moment: datetime, limit: datetime) -> bool:
    # A limit without a timezone uses the log's own timezone, so people can
    # type the same time that they see in the file.
    if limit.tzinfo is None:
        limit = limit.replace(tzinfo=moment.tzinfo)
    return moment < limit


@dataclass(frozen=True)
class TimeRange:
    """Includes `since` but stops just before `until`."""

    since: datetime | None = None
    until: datetime | None = None

    def contains(self, moment: datetime) -> bool:
        if self.since is not None and _is_before(moment, self.since):
            return False
        return self.until is None or _is_before(moment, self.until)

    @property
    def is_active(self) -> bool:
        return self.since is not None or self.until is not None

    @property
    def is_backwards(self) -> bool:
        if self.since is None or self.until is None:
            return False
        if (self.since.tzinfo is None) != (self.until.tzinfo is None):
            return False  # cannot be compared until a log timezone is known
        return self.since >= self.until
