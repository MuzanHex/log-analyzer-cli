"""Recognize errors that are the same problem with different details.

"User 12 not found" and "User 98 not found" both become
"User <num> not found", so they are counted together.
"""

import re

from loganalyzer.models import LogEntry

# Order matters: an address must be replaced before its separate numbers are.
REPLACEMENTS = [
    # /search?q=phone -> /search
    (re.compile(r"(?<=[\w/.-])\?\S+"), ""),
    (re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", re.I), "<uuid>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?"), "<time>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<ip>"),
    (re.compile(r"\b0x[0-9a-f]+\b", re.I), "<hex>"),
    # Long IDs such as 9f86d081884c. They must contain a digit, so that
    # ordinary words are left alone.
    (re.compile(r"\b(?=[a-f]*\d)[0-9a-f]{12,}\b", re.I), "<id>"),
]

# Some numbers say what went wrong, so they must stay: "status 502",
# "code 1", "port 5432", "Errno 111", "-> 502". Any other number is a detail.
NUMBER_PATTERN = re.compile(
    r"""
    (?P<keep>
        \b(?:status|code|port|errno)(?::[ ]|[ =:])\d+
        | \b(?:error|http)[ ]\d+
        | \bHTTP/[\d.]+
        | ->[ ]\d{3}\b
    )
    | (?<![\w.])\d+(?:\.\d+)?(?=(?:ms|s|m|h|[KMG]B)?\b)   # 4821, 2.5 or 30s
    """,
    re.VERBOSE | re.IGNORECASE,
)


def fingerprint(message: str) -> str:
    """Replace the details that change between copies of the same error."""
    for pattern, replacement in REPLACEMENTS:
        message = pattern.sub(replacement, message)
    return NUMBER_PATTERN.sub(lambda match: match["keep"] or "<num>", message)


def full_message(entry: LogEntry) -> str:
    """Add the exception from the stack trace, if there is one.

    "Report failed" can have many causes. The last unindented line of a stack
    trace, such as "ZeroDivisionError: division by zero", tells them apart.
    """
    for line in reversed(entry.details):
        if not line[0].isspace():
            return f"{entry.message} | {line}"
    return entry.message
