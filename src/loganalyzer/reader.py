"""Read log files one line at a time.

Lines are never all held in memory, so a very large file uses about as much
memory as a small one.
"""

import gzip
import io
import re
import sys
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from itertools import chain, islice

from loganalyzer.models import LogEntry, MalformedLine
from loganalyzer.parsers import PARSERS, ParseError

DETECTION_LINES = 50  # how many lines to look at when guessing the format
MAX_DETAIL_LINES = 100  # stops one endless stack trace from filling memory

# Lines that continue the entry above them: Python and Java stack traces.
CONTINUATION_PATTERN = re.compile(
    r"""
    ^(?:
        \s+\S                                  # indented text
        | Traceback[ ]\(most[ ]recent[ ]call   # Python
        | During[ ]handling[ ]of[ ]the[ ]above
        | The[ ]above[ ]exception[ ]was
        | Caused[ ]by:                         # Java
        | [\w.$]+(?:Error|Exception)(?::|$)    # ValueError: bad input
    )
    """,
    re.VERBOSE,
)


class UnknownFormatError(Exception):
    """No parser understands this file."""


@contextmanager
def open_log(path: str) -> Iterator[Iterable[str]]:
    """Open a text file, a .gz file, or standard input when path is '-'."""
    # errors="replace" keeps one bad byte from stopping the whole analysis.
    options = {"encoding": "utf-8-sig", "errors": "replace"}
    if path == "-":
        stream = io.TextIOWrapper(sys.stdin.buffer, **options)
        try:
            yield stream
        finally:
            stream.detach()  # leave the real standard input open
    elif path.endswith(".gz"):
        with gzip.open(path, "rt", **options) as stream:
            yield stream
    else:
        with open(path, **options) as stream:
            yield stream


def detect_format(lines: Iterable[str]) -> str:
    """Return the name of the format that understands the most lines."""
    scores = dict.fromkeys(PARSERS, 0)
    for line in lines:
        for name, parse in PARSERS.items():
            try:
                parse(line.rstrip("\r\n"), 0)
            except ParseError:
                continue
            scores[name] += 1

    best = max(scores, key=scores.get)
    if scores[best] == 0:
        raise UnknownFormatError("could not recognize the log format")
    return best


def detect_and_restore(lines: Iterable[str]) -> tuple[str, Iterator[str]]:
    """Detect the format, then hand back every line, including those used."""
    iterator = iter(lines)
    sample = list(islice(iterator, DETECTION_LINES))
    return detect_format(sample), chain(sample, iterator)


def parse_lines(
    lines: Iterable[str], format_name: str
) -> Iterator[LogEntry | MalformedLine]:
    """Yield one result per log entry. Bad lines are reported, not dropped."""
    parse = PARSERS[format_name]
    previous: LogEntry | None = None  # held back in case a stack trace follows

    for line_number, line in enumerate(lines, start=1):
        line = line.rstrip("\r\n")
        if not line.strip():
            continue

        try:
            entry = parse(line, line_number)
        except ParseError as error:
            is_continuation = (
                format_name == "app"
                and previous is not None
                and CONTINUATION_PATTERN.match(line)
            )
            if is_continuation:
                if len(previous.details) < MAX_DETAIL_LINES:
                    previous.details.append(line)
                continue
            if previous is not None:
                yield previous
                previous = None
            yield MalformedLine(line_number, line, str(error))
            continue

        if previous is not None:
            yield previous
        previous = entry

    if previous is not None:
        yield previous
