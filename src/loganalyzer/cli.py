"""The command-line interface."""

import argparse
import sys
import zlib
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from loganalyzer import __version__
from loganalyzer.analyzer import analyze
from loganalyzer.exporters import RENDERERS, export
from loganalyzer.filters import TimeRange, parse_since, parse_until
from loganalyzer.parsers import PARSERS
from loganalyzer.reader import (
    UnknownFormatError,
    detect_and_restore,
    open_log,
    parse_lines,
)
from loganalyzer.report import render_text

EXIT_OK = 0
EXIT_ERROR = 2  # argparse also uses 2 for bad arguments


class ExportError(Exception):
    """The report could not be saved."""


def whole_number(minimum: int) -> Callable[[str], int]:
    """Build an argument type that rejects numbers below the minimum."""

    def convert(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            value = minimum - 1
        if value < minimum:
            raise argparse.ArgumentTypeError(f"must be a whole number, {minimum} or more")
        return value

    return convert


def time_argument(parse: Callable[[str], datetime]) -> Callable[[str], datetime]:
    """Wrap a time parser so that a typing mistake gives a helpful message."""

    def convert(text: str) -> datetime:
        try:
            return parse(text)
        except (ValueError, OverflowError):
            raise argparse.ArgumentTypeError(
                f"'{text}' is not a time like '2026-12-27 14:00' or '2026-12-27'"
            ) from None

    return convert


def export_path(text: str) -> Path:
    """Check the path first, so a typing mistake is found before a long run."""
    path = Path(text)
    if path.suffix.lower() not in RENDERERS:
        raise argparse.ArgumentTypeError(f"'{text}' must end in {', '.join(RENDERERS)}")
    if not path.parent.is_dir():
        raise argparse.ArgumentTypeError(f"the folder '{path.parent}' does not exist")
    return path


def is_same_file(log_path: str, destination: Path) -> bool:
    if log_path == "-":
        return False
    try:
        return destination.samefile(log_path)
    except OSError:
        return False  # one of them does not exist


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loganalyzer",
        description="Analyze web server and application logs.",
    )
    parser.add_argument("file", help="log file, .gz file, or - for standard input")
    parser.add_argument(
        "--format",
        choices=["auto", *PARSERS],
        default="auto",
        help="log format (default: detect it automatically)",
    )
    parser.add_argument(
        "--since",
        type=time_argument(parse_since),
        metavar="TIME",
        help="only entries at or after this time, e.g. '2026-12-27 14:00'",
    )
    parser.add_argument(
        "--until",
        type=time_argument(parse_until),
        metavar="TIME",
        help="only entries before this time; a date alone includes that whole day",
    )
    parser.add_argument(
        "--top",
        type=whole_number(1),
        default=10,
        metavar="N",
        help="how many endpoints and errors to show (default: 10)",
    )
    parser.add_argument(
        "--export",
        type=export_path,
        action="append",
        default=[],
        metavar="FILE",
        help="save a .csv, .json or .html report, replacing an older one; can be repeated",
    )
    parser.add_argument(
        "--show-malformed",
        type=whole_number(0),
        default=5,
        metavar="N",
        help="how many malformed lines to show (default: 5)",
    )
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def run(args: argparse.Namespace, time_range: TimeRange) -> None:
    with open_log(args.file) as lines:
        format_name = args.format
        if format_name == "auto":
            format_name, lines = detect_and_restore(lines)
        analysis = analyze(parse_lines(lines, format_name), time_range, args.show_malformed)
    print(render_text(analysis, args.file, format_name, args.top))
    for destination in args.export:
        try:
            export(analysis, args.file, format_name, args.top, destination)
        except OSError as error:
            raise ExportError(f"cannot write {destination}: {error.strerror}") from error
        print(f"loganalyzer: saved {destination}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    time_range = TimeRange(args.since, args.until)
    if time_range.is_backwards:
        parser.error("--since must be earlier than --until")
    for destination in args.export:
        if is_same_file(args.file, destination):
            parser.error(f"--export {destination} would overwrite the log itself")

    try:
        run(args, time_range)
    except ExportError as error:
        print(f"loganalyzer: {error}", file=sys.stderr)
        return EXIT_ERROR
    except UnknownFormatError as error:
        print(f"loganalyzer: {args.file}: {error}", file=sys.stderr)
        print("Try choosing one with --format.", file=sys.stderr)
        return EXIT_ERROR
    except (OSError, EOFError, zlib.error) as error:  # last two: damaged .gz file
        reason = getattr(error, "strerror", None) or error
        print(f"loganalyzer: cannot read {args.file}: {reason}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_OK
