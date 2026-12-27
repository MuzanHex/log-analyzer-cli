"""Save an Analysis to a CSV, JSON or HTML file.

The file extension chooses the format. CSV and JSON contain every result; the
HTML report is for people, so it shows only the top ones.
"""

import csv
import io
import json
from datetime import datetime
from pathlib import Path

from loganalyzer.analyzer import Analysis
from loganalyzer.hints import build_hints
from loganalyzer.html_report import render_html

CSV_COLUMNS = ["section", "name", "count", "failed", "first_seen", "last_seen", "example"]


def source_name(path: str) -> str:
    """Use only the file name, so a shared report does not reveal your folders."""
    return "standard input" if path == "-" else Path(path).name


def _iso(moment: datetime | None) -> str | None:
    return None if moment is None else moment.isoformat()


def render_json(analysis: Analysis, source: str, format_name: str, top: int) -> str:
    data = {
        "source": source,
        "format": format_name,
        "entries": analysis.entries,
        "filtered_out": analysis.filtered_out,
        "malformed": analysis.malformed,
        "first_time": _iso(analysis.first_time),
        "last_time": _iso(analysis.last_time),
        "error_total": analysis.error_total,
        "levels": dict(analysis.levels.most_common()),
        "statuses": {str(code): n for code, n in sorted(analysis.statuses.items())},
        "endpoints": [
            {"endpoint": name, "requests": stats.requests, "failed": stats.failed}
            for name, stats in analysis.top_endpoints(None)
        ],
        "errors": [
            {
                "group": group,
                "example": stats.example,
                "count": stats.count,
                "first_seen": _iso(stats.first_seen),
                "last_seen": _iso(stats.last_seen),
            }
            for group, stats in analysis.top_errors(None)
        ],
        "spikes": [
            {
                "start": _iso(spike.start),
                "end": _iso(spike.end),
                "errors": spike.errors,
                "peak_per_minute": spike.peak,
                "normal_per_minute": round(spike.normal, 2),
                "main_error": spike.main_error,
                "main_error_count": spike.main_error_count,
            }
            for spike in analysis.spikes()
        ],
        "suspicious_ips": [
            {
                "ip": ip,
                "password_guessing": activity.guessing,
                "scanning": activity.scanning,
                "failed_logins": activity.failed_logins,
                "not_found": activity.not_found,
            }
            for ip, activity in analysis.suspicious_ips()
        ],
        "hints": [
            {"problem": hint.problem, "evidence": hint.evidence, "advice": hint.advice}
            for hint in build_hints(analysis)
        ],
    }
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def _safe_cell(text: str) -> str:
    """Stop a spreadsheet from running log text as a formula.

    Anyone can send a request that ends up in a log. If a cell starts with one
    of these characters, Excel may treat it as a formula, so add a quote mark.
    """
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def render_csv(analysis: Analysis, source: str, format_name: str, top: int) -> str:
    """Write one table. Filter by the 'section' column to see one kind of row."""
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)

    for status, count in sorted(analysis.statuses.items()):
        writer.writerow(["status", status, count, "", "", "", ""])
    for name, stats in analysis.top_endpoints(None):
        writer.writerow(
            ["endpoint", _safe_cell(name), stats.requests, stats.failed, "", "", ""]
        )
    for group, stats in analysis.top_errors(None):
        writer.writerow(
            [
                "error",
                _safe_cell(group),
                stats.count,
                "",
                _iso(stats.first_seen),
                _iso(stats.last_seen),
                _safe_cell(stats.example),
            ]
        )
    for ip, activity in analysis.suspicious_ips():
        if activity.guessing:
            writer.writerow(
                ["password_guessing", _safe_cell(ip), activity.failed_logins, "", "", "", ""]
            )
        if activity.scanning:
            writer.writerow(["scanning", _safe_cell(ip), activity.not_found, "", "", "", ""])
    return output.getvalue()


# To support a new export type, write a render function and add it here.
RENDERERS = {".csv": render_csv, ".json": render_json, ".html": render_html}


def export(
    analysis: Analysis, log_path: str, format_name: str, top: int, destination: Path
) -> None:
    render = RENDERERS[destination.suffix.lower()]
    text = render(analysis, source_name(log_path), format_name, top)
    # A log can contain broken characters that UTF-8 cannot store.
    destination.write_text(text, encoding="utf-8", errors="backslashreplace", newline="")
