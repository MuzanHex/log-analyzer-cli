"""Build a one-page HTML report.

The page is a single file with no JavaScript and nothing loaded from the
internet, so it can be emailed or opened offline. Log text is untrusted: every
piece of it goes through esc() so that it can never become part of the page.
"""

import html
from datetime import datetime, timedelta

from loganalyzer.analyzer import Analysis
from loganalyzer.hints import build_hints
from loganalyzer.report import clean, percent, status_name
from loganalyzer.timeline import errors_over_time

CHART_WIDTH = 920
CHART_HEIGHT = 250
PLOT_LEFT, PLOT_RIGHT = 44, 912
PLOT_TOP, PLOT_BOTTOM = 44, 216

STYLE = """
:root {
  color-scheme: light dark;
  --page: #f9f9f9; --surface: #ffffff; --ink: #191919; --muted: #666666;
  --grid: #e7e7e7; --axis: #c2c2c2; --series: #257de0; --series-hover: #1b64be;
}
@media (prefers-color-scheme: dark) {
  :root {
    --page: #0b0b0b; --surface: #191919; --ink: #efefef; --muted: #9c9c9c;
    --grid: #303030; --axis: #474747; --series: #338ced; --series-hover: #6aabf1;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--page); color: var(--ink);
  font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif;
}
main { max-width: 1000px; margin: 0 auto; padding: 32px 20px 64px; }
h1 { font-size: 26px; line-height: 1.25; margin: 0 0 4px; overflow-wrap: anywhere; }
h2 { font-size: 17px; margin: 0 0 12px; }
p { margin: 0; }
.muted { color: var(--muted); }
.lead { font-size: 17px; margin: 20px 0; max-width: 70ch; overflow-wrap: anywhere; }
section, .tiles > div {
  background: var(--surface); border: 1px solid var(--grid); border-radius: 8px;
}
section { padding: 20px; margin-top: 16px; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 16px; }
.tiles > div { padding: 14px 20px; }
.tiles strong { display: block; font-size: 28px; line-height: 1.2; font-weight: 600; }
.scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th { text-align: left; font-weight: 600; font-size: 13px; color: var(--muted); }
th, td { padding: 7px 16px 7px 0; border-bottom: 1px solid var(--grid); vertical-align: top; }
tr:last-child td { border-bottom: 0; }
.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.time { font-variant-numeric: tabular-nums; white-space: nowrap; }
.text { overflow-wrap: anywhere; min-width: 220px; width: 100%; }
code { font: 13px/1.5 ui-monospace, "Cascadia Mono", Menlo, Consolas, monospace; }
ol { margin: 0; padding-left: 22px; }
li + li { margin-top: 12px; }
summary { cursor: pointer; color: var(--muted); margin-top: 8px; }
svg { display: block; width: 100%; min-width: 640px; height: auto; }
svg text { font-size: 12px; fill: var(--muted); font-variant-numeric: tabular-nums; }
svg .value { fill: var(--ink); font-weight: 600; }
.grid { stroke: var(--grid); } .axis { stroke: var(--axis); }
.bar path { fill: var(--series); }
.bar .hit { fill: transparent; }
.bar .readout { visibility: hidden; fill: var(--ink); font-size: 13px; }
.bar:hover path, .bar:focus path { fill: var(--series-hover); }
.bar:hover .readout, .bar:focus .readout { visibility: visible; }
.bar:focus { outline: none; }
.bar:focus-visible .hit { stroke: var(--axis); }
svg:has(.bar:hover) .bar:not(:hover) .readout { visibility: hidden; }
@media print { section { break-inside: avoid; } details { display: none; } }
"""


def esc(value: object, limit: int = 300) -> str:
    """Make any text safe to place in the page."""
    return html.escape(clean(str(value), limit))


def _time(moment: datetime) -> str:
    return f"{moment:%Y-%m-%d %H:%M:%S}"


def _minute(moment: datetime) -> str:
    return f"{moment:%Y-%m-%d %H:%M}"


def _section(title: str, body: str) -> str:
    return f"<section>\n<h2>{esc(title)}</h2>\n{body}\n</section>"


def _table(columns: list[tuple[str, str]], rows: list[list[str]]) -> str:
    """Columns are (title, css class). Cells must already be safe HTML."""
    head = "".join(f'<th class="{css}">{title}</th>' for title, css in columns)
    body = "\n".join(
        "<tr>"
        + "".join(f'<td class="{css}">{cell}</td>' for (_, css), cell in zip(columns, row))
        + "</tr>"
        for row in rows
    )
    return (
        f'<div class="scroll"><table>\n<thead><tr>{head}</tr></thead>\n'
        f"<tbody>\n{body}\n</tbody>\n</table></div>"
    )


def render_html(analysis: Analysis, source: str, format_name: str, top: int) -> str:
    title = f"Log report: {source}"
    if analysis.first_time is None:
        period = "No entries to analyze"
    else:
        period = f"{_time(analysis.first_time)} to {analysis.last_time:%Y-%m-%d %H:%M:%S %Z}"
    parts = [
        f"<h1>{esc(title)}</h1>",
        f'<p class="muted">{esc(period)}, {esc(format_name)} format</p>',
        f'<p class="lead">{_lead(analysis)}</p>',
        _tiles(analysis),
        _chart(analysis),
        _spikes(analysis),
        _hints(analysis),
        _errors(analysis, top),
        _suspicious_ips(analysis, top),
        _statuses(analysis),
        _endpoints(analysis, top),
        _malformed(analysis),
    ]
    body = "\n".join(part for part in parts if part)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{esc(title)}</title>
<style>{STYLE}</style>
</head>
<body>
<main>
{body}
</main>
</body>
</html>
"""


def _lead(analysis: Analysis) -> str:
    """Say the most important finding in one or two sentences."""
    spikes = analysis.spikes()
    if spikes:
        worst = max(spikes, key=lambda spike: spike.errors)
        return (
            f"Errors jumped between {_minute(worst.start)} and {_minute(worst.end)}: "
            f"{worst.errors:,} errors, up to {worst.peak:,} a minute, compared with "
            f"{worst.normal:.1f} a minute normally. The main error was "
            f"<code>{esc(worst.main_error)}</code> ({worst.main_error_count:,} times)."
        )
    if analysis.error_total:
        return f"{analysis.error_total:,} errors were found, with no sudden increase."
    return "No errors were found."


def _tiles(analysis: Analysis) -> str:
    tiles = [
        ("Entries", f"{analysis.entries:,}"),
        ("Errors", f"{analysis.error_total:,}"),
        ("Error rate", percent(analysis.error_total, analysis.entries)),
        ("Malformed lines", f"{analysis.malformed:,}"),
    ]
    if analysis.filtered_out:
        tiles.append(("Outside time range", f"{analysis.filtered_out:,}"))
    cells = "".join(
        f'<div><span class="muted">{label}</span><strong>{value}</strong></div>'
        for label, value in tiles
    )
    return f'<div class="tiles">{cells}</div>'


def _step_name(step: timedelta) -> str:
    minutes = step // timedelta(minutes=1)
    for size, unit in [(24 * 60, "day"), (60, "hour"), (1, "minute")]:
        if minutes % size == 0:
            amount = minutes // size
            return unit if amount == 1 else f"{amount} {unit}s"
    raise AssertionError("a step is always whole minutes")


def _axis_top(highest: int) -> int:
    """Round up to a number that divides into four tidy steps."""
    scale = 1
    while True:
        for value in (4, 8, 12, 16, 20):
            if highest <= value * scale:
                return value * scale
        scale *= 10


def _chart(analysis: Analysis) -> str:
    if not analysis.error_total:
        return ""
    step, points = errors_over_time(
        analysis.error_minutes, analysis.first_time, analysis.last_time
    )
    if len(points) < 2:
        return ""

    slot = (PLOT_RIGHT - PLOT_LEFT) / len(points)
    width = min(24, slot - 2)  # leave a 2px gap between columns
    peak = max(count for _, count in points)
    axis_top = _axis_top(peak)
    height = PLOT_BOTTOM - PLOT_TOP
    time_format = "%Y-%m-%d" if step >= timedelta(days=1) else "%H:%M"
    if points[-1][0].date() != points[0][0].date() and step < timedelta(days=1):
        time_format = "%b %d %H:%M"

    shapes = []
    for line in range(5):
        value = axis_top * line // 4
        y = PLOT_BOTTOM - height * line / 4
        css = "grid" if line else "axis"
        shapes.append(
            f'<line class="{css}" x1="{PLOT_LEFT}" x2="{PLOT_RIGHT}" y1="{y:.1f}" y2="{y:.1f}"/>'
            f'<text x="{PLOT_LEFT - 8}" y="{y + 4:.1f}" text-anchor="end">{value:,}</text>'
        )

    label_every = -(-len(points) // 6)
    peak_labelled = False
    for index, (moment, count) in enumerate(points):
        center = PLOT_LEFT + slot * (index + 0.5)
        if index % label_every == 0:
            shapes.append(
                f'<text x="{center:.1f}" y="{PLOT_BOTTOM + 20}" text-anchor="middle">'
                f"{moment:{time_format}}</text>"
            )
        if count == 0:
            continue

        bar_height = max(1.0, height * count / axis_top)
        left, right = center - width / 2, center + width / 2
        y = PLOT_BOTTOM - bar_height
        radius = min(4, width / 2, bar_height)
        readout = f"{_minute(moment)}: {count:,} {'error' if count == 1 else 'errors'}"
        shapes.append(
            f'<g class="bar" tabindex="0" role="img" aria-label="{readout}">'
            f'<rect class="hit" x="{center - slot / 2:.1f}" y="{PLOT_TOP}" '
            f'width="{slot:.1f}" height="{height}"/>'
            f'<path d="M{left:.1f} {PLOT_BOTTOM}V{y + radius:.1f}'
            f"Q{left:.1f} {y:.1f} {left + radius:.1f} {y:.1f}"
            f"H{right - radius:.1f}Q{right:.1f} {y:.1f} {right:.1f} {y + radius:.1f}"
            f'V{PLOT_BOTTOM}Z"/>'
            f'<text class="readout" x="{PLOT_RIGHT}" y="16" text-anchor="end">{readout}</text>'
            "</g>"
        )
        if count == peak and not peak_labelled:
            peak_labelled = True
            shapes.append(
                f'<text class="value" x="{center:.1f}" y="{y - 6:.1f}" '
                f'text-anchor="middle">{count:,}</text>'
            )

    rows = [[_minute(moment), f"{count:,}"] for moment, count in points if count]
    table = _table([("Starting at", "time"), ("Errors", "num")], rows)
    svg = (
        f'<div class="scroll"><svg viewBox="0 0 {CHART_WIDTH} {CHART_HEIGHT}" '
        f'role="group" aria-label="Column chart of errors over time">\n'
        + "\n".join(shapes)
        + "\n</svg></div>"
    )
    return _section(
        f"Errors per {_step_name(step)}",
        f"{svg}\n<details><summary>Show as a table</summary>{table}</details>",
    )


def _spikes(analysis: Analysis) -> str:
    """List the spikes when there are several; one is already in the lead."""
    spikes = analysis.spikes()
    if len(spikes) < 2:
        return ""
    rows = [
        [
            _minute(spike.start),
            _minute(spike.end),
            f"{spike.errors:,}",
            f"<code>{esc(spike.main_error)}</code>",
        ]
        for spike in spikes
    ]
    columns = [("From", "time"), ("To", "time"), ("Errors", "num"), ("Main error", "text")]
    return _section("Error spikes", _table(columns, rows))


def _hints(analysis: Analysis) -> str:
    hints = build_hints(analysis)
    if not hints:
        return ""
    items = "\n".join(
        f"<li><strong>{esc(hint.problem)}</strong> "
        f'<span class="muted">({esc(hint.evidence)})</span><br>{esc(hint.advice)}</li>'
        for hint in hints
    )
    note = '<p class="muted">These are starting points, not confirmed causes.</p>'
    return _section("What to check", f"<ol>\n{items}\n</ol>\n<br>{note}")


def _errors(analysis: Analysis, top: int) -> str:
    rows = []
    for group, stats in analysis.top_errors(top):
        message = f"<code>{esc(group)}</code>"
        if stats.example != group:
            message += f'<br><code class="muted">e.g. {esc(stats.example)}</code>'
        rows.append(
            [f"{stats.count:,}", message, _time(stats.first_seen), _time(stats.last_seen)]
        )
    if not rows:
        return ""
    columns = [("Count", "num"), ("Error", "text"), ("First seen", "time"), ("Last seen", "time")]
    return _section(
        f"Top errors ({len(rows)} of {len(analysis.errors):,} groups)", _table(columns, rows)
    )


def _suspicious_ips(analysis: Analysis, top: int) -> str:
    found = analysis.suspicious_ips()
    rows = []
    for ip, activity in found[:top]:
        reasons = []
        if activity.guessing:
            reasons.append(f"{activity.failed_logins:,} failed logins")
        if activity.scanning:
            reasons.append(f"{activity.not_found:,} requests for missing pages")
        rows.append([f"<code>{esc(ip)}</code>", ", ".join(reasons)])
    if not rows:
        return ""
    return _section(
        f"Suspicious IPs ({len(rows)} of {len(found):,})",
        _table([("Address", "time"), ("Why", "text")], rows),
    )


def _statuses(analysis: Analysis) -> str:
    total = analysis.statuses.total()
    rows = [
        [f"{status} {esc(status_name(status))}", f"{count:,}", percent(count, total)]
        for status, count in sorted(analysis.statuses.items())
    ]
    if not rows:
        return ""
    columns = [("Status", "text"), ("Responses", "num"), ("Share", "num")]
    return _section("HTTP status", _table(columns, rows))


def _endpoints(analysis: Analysis, top: int) -> str:
    rows = [
        [
            f"<code>{esc(name)}</code>",
            f"{stats.requests:,}",
            f"{stats.failed:,}",
            percent(stats.failed, stats.requests),
        ]
        for name, stats in analysis.top_endpoints(top)
    ]
    if not rows:
        return ""
    columns = [("Endpoint", "text"), ("Requests", "num"), ("Failed", "num"), ("Failed share", "num")]
    return _section(
        f"Top endpoints ({len(rows)} of {len(analysis.endpoints):,})", _table(columns, rows)
    )


def _malformed(analysis: Analysis) -> str:
    rows = [
        [f"{item.line_number:,}", f"<code>{esc(item.raw)}</code>", esc(item.reason)]
        for item in analysis.malformed_examples
    ]
    if not rows:
        return ""
    columns = [("Line", "num"), ("Text", "text"), ("Reason", "time")]
    return _section(
        f"Malformed lines ({len(rows)} of {analysis.malformed:,})", _table(columns, rows)
    )
