# Log Analyzer CLI

[![Tests](https://github.com/MuzanHex/log-analyzer-cli/actions/workflows/tests.yml/badge.svg)](https://github.com/MuzanHex/log-analyzer-cli/actions/workflows/tests.yml)

A command-line tool that reads web server and application logs and helps you
find out what went wrong. It uses only the Python standard library.

![HTML report showing an error spike at 14:05](docs/report.png)

The picture shows the included sample log, which is generated data with a payment
outage, a password guessing attempt and a scanner. The tool finds all three.

## Features

- Reads three formats and detects which one a file uses:
  - Nginx and Apache access logs
  - plain-text application logs
  - JSON logs, one object per line
- Reports malformed lines with the line number and the reason
- Keeps a stack trace together with the error that caused it
- Counts HTTP statuses, with totals for 2xx, 4xx and 5xx
- Ranks the most requested endpoints and shows how many requests failed
- Groups similar errors, so `User 12 not found` and `User 98 not found` count as
  one problem, and shows when each group was first and last seen
- Finds error spikes and gives you the exact time range to look at
- Flags addresses that guess passwords or scan for private files
- Suggests what to check next
- Exports to CSV, JSON and a one-page HTML report
- Filters by time
- Reads one line at a time instead of loading the whole file
- Reads `.gz` files and standard input

## Install

Requires Python 3.11 or newer.

```bash
git clone https://github.com/MuzanHex/log-analyzer-cli.git
cd log-analyzer-cli
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Use

```bash
loganalyzer samples/access.log
loganalyzer samples/app.log --show-malformed 10
cat samples/service.jsonl | loganalyzer -

# Look only at the five minutes when payments failed
loganalyzer samples/access.log --since "2026-12-27 14:05" --until "2026-12-27 14:10"
```

| Option | Meaning |
|---|---|
| `--since TIME` | Only entries at or after this time |
| `--until TIME` | Only entries before this time; a date alone includes that whole day |
| `--top N` | How many endpoints and errors to show (default 10) |
| `--export FILE` | Save a `.csv`, `.json` or `.html` report; can be repeated |
| `--format NAME` | `access`, `app`, `json` or `auto` (default) |
| `--show-malformed N` | How many malformed lines to show (default 5) |

`--since` and `--until` use the same timezone as the log unless you add one, as
in `2026-12-27 14:05+06:00`. Malformed lines have no readable time, so they are
always counted.

Log times without a timezone are treated as UTC.

## Reports

```bash
loganalyzer samples/access.log --export report.html --export report.json
```

| File | Best for | Contains |
|---|---|---|
| `.html` | Sharing with people | A chart and the top results, in one file that works offline |
| `.json` | Other programs | Every result |
| `.csv` | Excel and Google Sheets | Statuses, endpoints, errors and suspicious IPs in one table; filter it by `section` |

See [docs/sample-report.html](docs/sample-report.html) for an example; download
it and open it in a browser. An older report with the same name is replaced.

Anyone can send a request that ends up in a log, so log text is treated as
untrusted. It is escaped in the HTML report, and CSV cells that a spreadsheet
could run as a formula start with `'`.

## How detection works

The rules are simple on purpose, so every result can be explained.

| Finding | Rule |
|---|---|
| Error group | Numbers, IDs, addresses and times are replaced with placeholders. Status codes, ports and error codes stay, because they say what went wrong. |
| Error spike | A minute with at least 10 errors and at least 5 times the median minute |
| Password guessing | 10 failed logins (401 or 403 on a login page) from one IP within 5 minutes |
| Scanning | 6 different missing pages (404) from one IP within 5 minutes |

Known limits:

- Spike detection needs at least 10 minutes of log. If errors fill more than
  half of the log, they count as normal and are not reported as a spike.
- Login pages that answer 200 for a wrong password are not detected.
- Behind a proxy, the log may show the proxy's IP instead of the visitor's.
- Hints are things to check, not confirmed causes.

## Project layout

| Path | Purpose |
|---|---|
| `src/loganalyzer/models.py` | The shared shape of a log entry |
| `src/loganalyzer/parsers.py` | One parser for each log format |
| `src/loganalyzer/reader.py` | Opens files, detects the format, reads lines |
| `src/loganalyzer/filters.py` | Time range filter |
| `src/loganalyzer/analyzer.py` | Counts statuses, endpoints and errors |
| `src/loganalyzer/grouping.py` | Groups similar errors |
| `src/loganalyzer/spikes.py` | Finds error spikes |
| `src/loganalyzer/security.py` | Finds suspicious IPs |
| `src/loganalyzer/hints.py` | Rules that suggest what to check |
| `src/loganalyzer/report.py` | Formats the result for the terminal |
| `src/loganalyzer/exporters.py` | Saves CSV and JSON files |
| `src/loganalyzer/html_report.py` | Builds the HTML report |
| `src/loganalyzer/timeline.py` | Divides the log into time steps for the chart |
| `src/loganalyzer/cli.py` | The command and its options |
| `scripts/generate_sample_logs.sh` | Creates the files in `samples/` |

## Test

```bash
pytest
```
