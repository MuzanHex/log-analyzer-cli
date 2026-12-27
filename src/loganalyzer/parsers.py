"""Turn raw text lines into LogEntry objects.

There is one parse function per log format. Each takes a line and returns a
LogEntry, or raises ParseError with a reason a person can read.
"""

import json
import re
from collections.abc import Callable
from datetime import datetime, timezone

from loganalyzer.models import LogEntry


class ParseError(ValueError):
    """The line does not match the expected format."""


# Different programs use different names for the same level.
LEVEL_ALIASES = {
    "TRACE": "DEBUG",
    "DEBUG": "DEBUG",
    "INFO": "INFO",
    "NOTICE": "INFO",
    "WARN": "WARNING",
    "WARNING": "WARNING",
    "ERR": "ERROR",
    "ERROR": "ERROR",
    "SEVERE": "ERROR",
    "CRIT": "CRITICAL",
    "CRITICAL": "CRITICAL",
    "FATAL": "CRITICAL",
    "ALERT": "CRITICAL",
    "EMERG": "CRITICAL",
}

# Example:
# 192.0.2.10 - - [27/Dec/2026:14:05:01 +0000] "GET /home HTTP/1.1" 200 512 "-" "curl"
ACCESS_PATTERN = re.compile(
    r"""
    ^(?P<ip>\S+)                              # client address
    [ ]\S+[ ]\S+                              # identity and user (not used)
    [ ]\[(?P<time>[^\]]+)\]                   # [27/Dec/2026:14:05:01 +0000]
    [ ]"(?P<request>(?:[^"\\]|\\.)*)"         # "GET /home HTTP/1.1"
    [ ](?P<status>[1-5]\d{2})                 # 200
    [ ](?P<size>\d+|-)                        # 512, or - when there is no body
    (?:[ ].*)?$                               # referrer, user agent, other extras
    """,
    re.VERBOSE,
)

REQUEST_PATTERN = re.compile(r"^(?P<method>[A-Z]+) (?P<path>\S+)(?: HTTP/[\d.]+)?$")

# Example:
# 2026-12-27 14:05:01,123 ERROR [payments] Gateway timeout for order 4821
APP_PATTERN = re.compile(
    r"""
    ^\[?(?P<time>
        \d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}   # date and time
        (?:[.,]\d+)?                             # optional fraction of a second
        (?:Z|[+-]\d{2}:?\d{2})?                  # optional timezone
    )\]?
    \s+\[?(?P<level>[A-Za-z]+)\]?:?              # ERROR, [ERROR] or ERROR:
    \s+(?P<message>\S.*)$
    """,
    re.VERBOSE,
)


def normalize_level(text: str) -> str:
    """Convert a level name such as 'warn' to its standard form."""
    try:
        return LEVEL_ALIASES[text.upper()]
    except KeyError:
        raise ParseError(f"unknown log level '{text[:20]}'") from None


def level_from_status(status: int) -> str:
    """Access logs have no level, so work one out from the HTTP status."""
    if status >= 500:
        return "ERROR"
    if status >= 400:
        return "WARNING"
    return "INFO"


def parse_iso_time(text: str) -> datetime:
    """Parse a time like 2026-12-27T14:05:01Z. No timezone means UTC."""
    try:
        value = datetime.fromisoformat(text)
    except ValueError:
        raise ParseError("invalid timestamp") from None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value


def parse_access(line: str, line_number: int) -> LogEntry:
    """Parse one Nginx or Apache access log line."""
    match = ACCESS_PATTERN.match(line)
    if match is None:
        raise ParseError("does not match the access log format")

    try:
        timestamp = datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        raise ParseError("invalid timestamp") from None

    # Broken clients and bots can send a request that is not real HTTP. The
    # server still logs it correctly, so keep the entry without a path.
    request = REQUEST_PATTERN.match(match["request"])
    request_text = f"{request['method']} {request['path']}" if request else match["request"]
    status = int(match["status"])
    return LogEntry(
        line_number=line_number,
        timestamp=timestamp,
        level=level_from_status(status),
        message=f"{request_text} -> {status}",
        ip=match["ip"],
        method=request["method"] if request else None,
        path=request["path"] if request else None,
        status=status,
        size=None if match["size"] == "-" else int(match["size"]),
    )


def parse_app(line: str, line_number: int) -> LogEntry:
    """Parse one plain-text application log line."""
    match = APP_PATTERN.match(line)
    if match is None:
        raise ParseError("does not match the application log format")
    return LogEntry(
        line_number=line_number,
        timestamp=parse_iso_time(match["time"]),
        level=normalize_level(match["level"]),
        message=match["message"].rstrip(),
    )


def _first(data: dict, *names: str) -> object:
    """Return the first of these fields that is present, or None."""
    for name in names:
        if data.get(name) is not None:
            return data[name]
    return None


def _parse_json_time(value: object) -> datetime:
    """JSON logs store time as text or as seconds/milliseconds since 1970."""
    if isinstance(value, str):
        return parse_iso_time(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            seconds = value / 1000 if abs(value) > 1e11 else value
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (ValueError, OverflowError, OSError):
            raise ParseError("invalid timestamp") from None
    raise ParseError("missing timestamp")


def _parse_json_status(value: object) -> int | None:
    """Return a valid HTTP status, or None if there is not one."""
    if isinstance(value, str) and re.fullmatch(r"[1-5][0-9]{2}", value):
        return int(value)
    if type(value) is int and 100 <= value <= 599:
        return value
    return None


def parse_json(line: str, line_number: int) -> LogEntry:
    """Parse one JSON log line (one JSON object per line)."""
    try:
        data = json.loads(line)
    except (ValueError, RecursionError):
        raise ParseError("invalid JSON") from None
    if not isinstance(data, dict):
        raise ParseError("JSON value is not an object")

    timestamp = _parse_json_time(_first(data, "timestamp", "time", "ts", "@timestamp"))
    message = _first(data, "message", "msg")
    if message is None:
        raise ParseError("missing message")

    status = _parse_json_status(_first(data, "status", "status_code"))
    level = _first(data, "level", "severity", "levelname")
    if level is not None:
        level = normalize_level(str(level))
    elif status is not None:
        level = level_from_status(status)
    else:
        raise ParseError("missing log level")

    ip = _first(data, "ip", "client_ip", "remote_addr")
    method = _first(data, "method")
    path = _first(data, "path", "url")
    return LogEntry(
        line_number=line_number,
        timestamp=timestamp,
        level=level,
        message=str(message),
        ip=None if ip is None else str(ip),
        method=None if method is None else str(method),
        path=None if path is None else str(path),
        status=status,
    )


Parser = Callable[[str, int], LogEntry]

# To support a new format, write a parse function and add it here.
PARSERS: dict[str, Parser] = {
    "access": parse_access,
    "app": parse_app,
    "json": parse_json,
}
