"""Show an Analysis as text in the terminal."""

from http import HTTPStatus

from loganalyzer.analyzer import Analysis
from loganalyzer.hints import build_hints

MAX_TEXT = 90


def clean(text: str, limit: int = MAX_TEXT) -> str:
    """Shorten text and escape hidden characters that could alter a terminal."""
    safe = "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text[:limit])
    return safe + "..." if len(text) > limit else safe


def percent(part: int, whole: int) -> str:
    return f"{part / whole:.1%}" if whole else "0.0%"


def status_name(status: int) -> str:
    try:
        return HTTPStatus(status).phrase
    except ValueError:
        return ""  # custom codes such as Nginx's 499


def render_text(analysis: Analysis, path: str, format_name: str, top: int) -> str:
    lines = [
        f"File:       {clean(path)}",
        f"Format:     {format_name}",
        f"Entries:    {analysis.entries}",
    ]
    if analysis.filtered_out:
        lines.append(f"Filtered:   {analysis.filtered_out} outside the time range")
    lines.append(f"Malformed:  {analysis.malformed}")
    if analysis.first_time is not None:
        lines.append(f"Time range: {analysis.first_time} to {analysis.last_time}")

    if analysis.entries == 0:
        lines += ["", "No entries to analyze."]
    else:
        lines += _levels(analysis)
        lines += _statuses(analysis)
        lines += _endpoints(analysis, top)
        lines += _errors(analysis, top)
        lines += _spikes(analysis)
        lines += _suspicious_ips(analysis, top)
        lines += _hints(analysis)
    lines += _malformed(analysis)
    return "\n".join(lines)


def _levels(analysis: Analysis) -> list[str]:
    lines = ["", "Levels"]
    for level, count in analysis.levels.most_common():
        lines.append(f"  {level:<9} {count:>7}  {percent(count, analysis.entries):>6}")
    return lines


def _statuses(analysis: Analysis) -> list[str]:
    if not analysis.statuses:
        return []
    total = analysis.statuses.total()
    summary = ", ".join(
        f"{name} {percent(count, total)}" for name, count in analysis.status_classes().items()
    )
    lines = ["", f"HTTP status ({summary})"]
    for status, count in sorted(analysis.statuses.items()):
        name = f"{status} {status_name(status)}"
        lines.append(f"  {name:<26} {count:>7}  {percent(count, total):>6}")
    return lines


def _endpoints(analysis: Analysis, top: int) -> list[str]:
    ranked = analysis.top_endpoints(top)
    if not ranked:
        return []
    lines = [
        "",
        f"Top endpoints (showing {len(ranked)} of {len(analysis.endpoints)})",
        "  requests  failed  endpoint",
    ]
    for name, stats in ranked:
        failed = percent(stats.failed, stats.requests)
        lines.append(f"  {stats.requests:>8}  {failed:>6}  {clean(name)}")
    return lines


def _errors(analysis: Analysis, top: int) -> list[str]:
    ranked = analysis.top_errors(top)
    if not ranked:
        return ["", "No errors found."]
    lines = [
        "",
        f"Top errors (showing {len(ranked)} of {len(analysis.errors)} groups, "
        f"{analysis.error_total} in total)",
        "     count  first seen           last seen            message",
    ]
    for group, stats in ranked:
        first = f"{stats.first_seen:%Y-%m-%d %H:%M:%S}"
        last = f"{stats.last_seen:%Y-%m-%d %H:%M:%S}"
        lines.append(f"  {stats.count:>8}  {first}  {last}  {clean(group)}")
        if stats.example != group:
            lines.append(f"{'':>54}e.g. {clean(stats.example)}")
    return lines


def _spikes(analysis: Analysis) -> list[str]:
    spikes = analysis.spikes()
    if not spikes:
        return []
    lines = ["", "Error spikes"]
    for spike in spikes:
        start, end = f"{spike.start:%Y-%m-%d %H:%M}", f"{spike.end:%Y-%m-%d %H:%M}"
        lines += [
            f"  {start} to {end}: {spike.errors} errors, up to {spike.peak} a minute "
            f"(normally {spike.normal:.1f})",
            f"    mostly: {clean(spike.main_error)} ({spike.main_error_count} times)",
            f'    look closer: --since "{start}" --until "{end}"',
        ]
    return lines


def _suspicious_ips(analysis: Analysis, top: int) -> list[str]:
    found = analysis.suspicious_ips()
    if not found:
        return []
    lines = ["", f"Suspicious IPs (showing {min(top, len(found))} of {len(found)})"]
    for ip, activity in found[:top]:
        reasons = []
        if activity.guessing:
            reasons.append(f"{activity.failed_logins} failed logins")
        if activity.scanning:
            reasons.append(f"{activity.not_found} requests for missing pages")
        lines.append(f"  {clean(ip):<18} {', '.join(reasons)}")
    return lines


def _hints(analysis: Analysis) -> list[str]:
    hints = build_hints(analysis)
    if not hints:
        return []
    lines = ["", "Hints (things to check, not confirmed causes)"]
    for number, hint in enumerate(hints, start=1):
        lines.append(f"  {number}. {hint.problem} ({clean(hint.evidence)})")
        lines.append(f"     {hint.advice}")
    return lines


def _malformed(analysis: Analysis) -> list[str]:
    examples = analysis.malformed_examples
    if not examples:
        return []
    lines = ["", f"Malformed lines (showing {len(examples)} of {analysis.malformed})"]
    for item in examples:
        lines.append(f"  line {item.line_number}: {item.reason}: {clean(item.raw)}")
    return lines
