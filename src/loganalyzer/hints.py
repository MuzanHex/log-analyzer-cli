"""Suggest what to check, based on simple rules.

Each hint names the evidence it came from. A hint is a starting point for a
person, not a confirmed cause.
"""

import re
from dataclasses import dataclass

from loganalyzer.analyzer import Analysis

MIN_STATUS_COUNT = 5  # fewer responses than this do not need a hint


@dataclass(frozen=True, slots=True)
class Hint:
    problem: str
    evidence: str
    advice: str


# status codes -> problem, advice
STATUS_RULES = [
    (
        (502, 504),
        "The web server could not get an answer from the service behind it",
        "Check that the backend service is running, then read its log for the same time.",
    ),
    (
        (503,),
        "The service was unavailable",
        "Check for overload, a restart or maintenance at that time.",
    ),
    (
        (500,),
        "The application failed while handling requests",
        "Look for a stack trace in the application log at the same time.",
    ),
    (
        (429,),
        "Clients were sending too many requests",
        "Find the busiest clients, then review the rate limit.",
    ),
]

# words in an error message -> problem, advice
MESSAGE_RULES = [
    (
        re.compile(r"no space left|disk (?:is )?full", re.I),
        "The disk is full",
        "Run 'df -h', then remove or rotate old files.",
    ),
    (
        re.compile(r"out of memory|OutOfMemory|MemoryError|cannot allocate memory", re.I),
        "The program ran out of memory",
        "Check memory use and recent changes, then review the memory limit.",
    ),
    (
        re.compile(r"too many connections|connection pool|pool exhausted", re.I),
        "The connection limit was reached",
        "Look for connections that are never closed, then review the pool size.",
    ),
    (
        re.compile(r"connection refused|ECONNREFUSED", re.I),
        "Nothing was listening at the address the program called",
        "Check that the other service is running and that the host and port are right.",
    ),
    (
        re.compile(r"time[d]?[ -]?out", re.I),
        "Another service was too slow to answer",
        "Check the health of that service and the network between the two.",
    ),
    (
        re.compile(r"permission denied|EACCES", re.I),
        "The program was not allowed to use a file or resource",
        "Check the owner and permissions of the file named in the error.",
    ),
    (
        re.compile(r"certificate (?:has )?expired|certificate verify failed", re.I),
        "A security certificate was rejected",
        "Check the certificate's expiry date, its host name and the server's clock.",
    ),
]


def build_hints(analysis: Analysis) -> list[Hint]:
    return [
        *_spike_hints(analysis),
        *_status_hints(analysis),
        *_message_hints(analysis),
        *_ip_hints(analysis),
    ]


def _spike_hints(analysis: Analysis) -> list[Hint]:
    spikes = analysis.spikes()
    if not spikes:
        return []
    worst = max(spikes, key=lambda spike: spike.errors)
    return [
        Hint(
            "Errors increased suddenly",
            f"{worst.errors} errors from {worst.start:%Y-%m-%d %H:%M}",
            "Check what changed just before then: a deployment, a setting or a server.",
        )
    ]


def _status_hints(analysis: Analysis) -> list[Hint]:
    hints = []
    for codes, problem, advice in STATUS_RULES:
        counts = {code: analysis.statuses[code] for code in codes if analysis.statuses[code]}
        if sum(counts.values()) >= MIN_STATUS_COUNT:
            evidence = ", ".join(f"{count} x status {code}" for code, count in counts.items())
            hints.append(Hint(problem, evidence, advice))
    return hints


def _message_hints(analysis: Analysis) -> list[Hint]:
    hints = []
    for pattern, problem, advice in MESSAGE_RULES:
        count = sum(
            stats.count for group, stats in analysis.errors.items() if pattern.search(group)
        )
        if count:
            hints.append(Hint(problem, f"{count} matching error messages", advice))
    return hints


def _ip_hints(analysis: Analysis) -> list[Hint]:
    suspicious = analysis.suspicious_ips()
    guessing = [ip for ip, activity in suspicious if activity.guessing]
    scanning = [ip for ip, activity in suspicious if activity.scanning]
    hints = []
    if guessing:
        hints.append(
            Hint(
                "Someone may be guessing passwords",
                _name_ips(guessing),
                "Limit login attempts and check whether any login from there succeeded. "
                "Before blocking, make sure it is not your own proxy.",
            )
        )
    if scanning:
        hints.append(
            Hint(
                "Someone may be scanning for private files",
                _name_ips(scanning),
                "Make sure files such as .env and .git are not public. "
                "Broken links on your own site can look similar.",
            )
        )
    return hints


def _name_ips(ips: list[str]) -> str:
    extra = f" and {len(ips) - 3} more" if len(ips) > 3 else ""
    return ", ".join(ips[:3]) + extra
