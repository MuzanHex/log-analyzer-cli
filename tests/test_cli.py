import gzip
import io
import sys
from pathlib import Path

import pytest

from loganalyzer.cli import main

SAMPLES = Path(__file__).parent.parent / "samples"


@pytest.mark.parametrize(
    ("name", "format_name", "entries"),
    [("access.log", "access", 744), ("app.log", "app", 246), ("service.jsonl", "json", 220)],
)
def test_sample_files(capsys, name, format_name, entries):
    assert main([str(SAMPLES / name)]) == 0
    output = capsys.readouterr().out
    assert f"Format:     {format_name}\n" in output
    assert f"Entries:    {entries}\n" in output
    assert "Malformed:  3\n" in output


def test_reads_standard_input(capsys, monkeypatch):
    data = io.BytesIO(b"2026-12-27 14:05:01 ERROR Failed\n")
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(data))
    assert main(["-"]) == 0
    assert "Entries:    1\n" in capsys.readouterr().out


def test_missing_file(capsys):
    assert main(["does-not-exist.log"]) == 2
    assert "cannot read does-not-exist.log" in capsys.readouterr().err


def test_unknown_format(capsys, tmp_path):
    path = tmp_path / "notes.txt"
    path.write_text("just some notes\n")
    assert main([str(path)]) == 2
    assert "could not recognize the log format" in capsys.readouterr().err


def test_damaged_gzip(capsys, tmp_path):
    path = tmp_path / "app.log.gz"
    path.write_bytes(gzip.compress(b"2026-12-27 14:05:01 INFO ok\n" * 50)[:-12])
    assert main([str(path)]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_control_characters_are_not_sent_to_the_terminal(capsys, tmp_path):
    path = tmp_path / "app.log"
    path.write_text("2026-12-27 14:05:01 INFO ok\n\x1b[2Jgarbage\n")
    assert main([str(path)]) == 0
    assert "\x1b" not in capsys.readouterr().out


def test_negative_show_malformed_is_rejected():
    with pytest.raises(SystemExit) as error:
        main(["app.log", "--show-malformed", "-1"])
    assert error.value.code == 2


def test_payment_outage_is_the_top_error(capsys):
    assert main([str(SAMPLES / "access.log"), "--top", "1"]) == 0
    output = capsys.readouterr().out
    assert "502 Bad Gateway                100   13.4%" in output
    assert "Top endpoints (showing 1 of 17)" in output
    assert "POST /api/payments -> 502" in output


def test_time_filter(capsys):
    window = ["--since", "2026-12-27 14:05", "--until", "2026-12-27 14:10"]
    assert main([str(SAMPLES / "app.log"), *window]) == 0
    output = capsys.readouterr().out
    assert "Entries:    105\n" in output
    assert "Filtered:   141 outside the time range\n" in output


def test_filter_that_matches_nothing(capsys):
    assert main([str(SAMPLES / "app.log"), "--since", "2030-01-01"]) == 0
    assert "No entries to analyze." in capsys.readouterr().out


@pytest.mark.parametrize(
    ("options", "message"),
    [
        (["--since", "yesterday"], "is not a time like"),
        (["--until", "9999-12-31"], "is not a time like"),
        (["--top", "0"], "must be a whole number, 1 or more"),
        (["--top", "abc"], "must be a whole number, 1 or more"),
        (["--since", "2026-12-28", "--until", "2026-12-27"], "must be earlier"),
    ],
)
def test_bad_options(capsys, options, message):
    with pytest.raises(SystemExit) as error:
        main(["app.log", *options])
    assert error.value.code == 2
    assert message in capsys.readouterr().err


def test_control_characters_in_an_error_message_are_escaped(capsys, tmp_path):
    path = tmp_path / "app.log"
    path.write_text("2026-12-27 14:05:01 ERROR bad \x1b[31mred\n")
    assert main([str(path)]) == 0
    output = capsys.readouterr().out
    assert "\x1b" not in output
    assert r"bad \x1b[31mred" in output


def test_sample_story_is_found(capsys):
    main([str(SAMPLES / "access.log")])
    output = capsys.readouterr().out
    assert '--since "2026-12-27 14:05" --until "2026-12-27 14:10"' in output
    assert "203.0.113.66       36 failed logins" in output
    assert "198.51.100.23      8 requests for missing pages" in output
    assert "Hints (things to check" in output


def test_similar_errors_are_grouped(capsys):
    main([str(SAMPLES / "app.log")])
    output = capsys.readouterr().out
    assert "Top errors (showing 3 of 3 groups, 123 in total)" in output
    assert "Gateway timeout for order <num> after <num>s" in output
    assert "e.g. [payments] Gateway timeout for order" in output
