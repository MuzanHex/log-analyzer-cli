"""The data shapes shared by the whole program.

Every log format is converted into the same LogEntry, so the analysis code
never needs to know which kind of file a line came from.
"""

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(slots=True)
class LogEntry:
    """One log line that was understood."""

    line_number: int
    timestamp: datetime  # always has a timezone
    level: str  # DEBUG, INFO, WARNING, ERROR or CRITICAL
    message: str

    # Only filled in for web requests.
    ip: str | None = None
    method: str | None = None
    path: str | None = None
    status: int | None = None
    size: int | None = None

    # Extra lines that belong to this entry, such as a stack trace.
    details: list[str] = field(default_factory=list)


@dataclass(slots=True)
class MalformedLine:
    """One log line that could not be understood, and why."""

    line_number: int
    raw: str
    reason: str
