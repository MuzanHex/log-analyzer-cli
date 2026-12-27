import csv
import json
from html.parser import HTMLParser
from pathlib import Path

import pytest

from loganalyzer.cli import main

SAMPLES = Path(__file__).parent.parent / "samples"
ACCESS = '192.0.2.1 - - [27/Dec/2026:14:05:01 +0000] "GET {} HTTP/1.1" {} 5\n'


def run(log, tmp_path, *names):
    options = [part for name in names for part in ("--export", str(tmp_path / name))]
    return main([str(log), *options])


def read_csv(path):
    with open(path, encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def test_json_report(tmp_path, capsys):
    assert run(SAMPLES / "access.log", tmp_path, "r.json") == 0
    data = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert (data["source"], data["entries"], data["malformed"]) == ("access.log", 744, 3)
    assert data["statuses"]["502"] == 100
    assert len(data["endpoints"]) == 17
    assert data["errors"][0]["count"] == 100
    assert data["spikes"][0]["start"] == "2026-12-27T14:05:00+00:00"
    assert {item["ip"] for item in data["suspicious_ips"]} == {"203.0.113.66", "198.51.100.23"}
    assert len(data["hints"]) == 5


def test_csv_report(tmp_path, capsys):
    assert run(SAMPLES / "access.log", tmp_path, "r.csv") == 0
    rows = read_csv(tmp_path / "r.csv")
    statuses = {row["name"]: row["count"] for row in rows if row["section"] == "status"}
    assert statuses == {"200": "562", "401": "36", "404": "26", "500": "20", "502": "100"}
    assert sum(row["section"] == "endpoint" for row in rows) == 17
    assert sum(int(row["count"]) for row in rows if row["section"] == "error") == 120
    assert all(None not in row and None not in row.values() for row in rows)


def test_csv_does_not_contain_formulas(tmp_path, capsys):
    log = tmp_path / "app.log"
    log.write_text('2026-12-27 14:05:01 ERROR =HYPERLINK("http://bad.example","x")\n')
    assert run(log, tmp_path, "r.csv") == 0
    (row,) = read_csv(tmp_path / "r.csv")
    assert row["name"].startswith("'=")
    assert row["example"].startswith("'=")


class TagCollector(HTMLParser):
    """Collect tags, and check that each one is closed in the right order."""

    VOID = {"meta", "br"}

    def __init__(self):
        super().__init__()
        self.open, self.seen = [], []

    def handle_starttag(self, tag, attrs):
        self.seen.append(tag)
        if tag not in self.VOID:
            self.open.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.seen.append(tag)

    def handle_endtag(self, tag):
        assert self.open.pop() == tag


def tags(path):
    collector = TagCollector()
    collector.feed(path.read_text(encoding="utf-8"))
    collector.close()
    assert collector.open == []
    return collector.seen


@pytest.mark.parametrize("name", ["access.log", "app.log", "service.jsonl"])
def test_html_report_is_well_formed(tmp_path, capsys, name):
    assert run(SAMPLES / name, tmp_path, "r.html") == 0
    assert "svg" in tags(tmp_path / "r.html")
    assert "Errors jumped between 2026-12-27 14:05 and 2026-12-27 14:10" in (
        tmp_path / "r.html"
    ).read_text(encoding="utf-8")


def test_html_report_escapes_log_text(tmp_path, capsys):
    attack = "<script>alert(1)</script><img/src=x>"
    log = tmp_path / "<b>access.log"
    log.write_text(
        ACCESS.format(f"/{attack}", 500)
        + ACCESS.format("/", 200).replace("192.0.2.1", attack)
        + attack
        + "\n"
    )
    assert run(log, tmp_path, "r.html") == 0
    seen = tags(tmp_path / "r.html")
    assert "script" not in seen
    assert "img" not in seen
    assert "b" not in seen


def test_empty_result_can_be_exported(tmp_path, capsys):
    paths = [str(tmp_path / f"r{suffix}") for suffix in (".csv", ".json", ".html")]
    options = [part for path in paths for part in ("--export", path)]
    assert main([str(SAMPLES / "app.log"), "--since", "2030-01-01", *options]) == 0
    assert read_csv(paths[0]) == []
    assert json.loads(Path(paths[1]).read_text())["first_time"] is None
    assert "No entries to analyze" in Path(paths[2]).read_text()


def test_broken_characters_do_not_stop_an_export(tmp_path, capsys):
    log = tmp_path / "s.jsonl"
    log.write_text(
        '{"ts": "2026-12-27T14:05:01Z", "level": "error", "msg": "\\ud800 \u09ac\u09be\u0982\u09b2\u09be"}\n',
        encoding="utf-8",
    )
    assert run(log, tmp_path, "r.csv", "r.json", "r.html") == 0
    data = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert "\u09ac\u09be\u0982\u09b2\u09be" in data["errors"][0]["group"]


@pytest.mark.parametrize(
    ("destination", "message"),
    [("report.pdf", "must end in .csv, .json, .html"), ("missing/r.csv", "does not exist")],
)
def test_bad_destination(tmp_path, capsys, monkeypatch, destination, message):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as error:
        main([str(SAMPLES / "app.log"), "--export", destination])
    assert error.value.code == 2
    assert message in capsys.readouterr().err


def test_the_log_itself_is_never_overwritten(tmp_path, capsys):
    log = tmp_path / "app.json"
    log.write_text('{"ts": 1, "level": "info", "msg": "x"}\n')
    before = log.read_text()
    with pytest.raises(SystemExit):
        run(log, tmp_path, "app.json")
    assert "would overwrite the log" in capsys.readouterr().err
    assert log.read_text() == before


def test_write_failure_is_reported(tmp_path, capsys):
    (tmp_path / "r.csv").mkdir()
    assert run(SAMPLES / "app.log", tmp_path, "r.csv") == 2
    assert "cannot write" in capsys.readouterr().err


def test_html_lists_every_spike_when_there_are_several(tmp_path, capsys):
    log = tmp_path / "app.log"
    lines = ["2026-12-27 14:00:00 INFO start", "2026-12-27 14:59:00 INFO end"]
    lines += ["2026-12-27 14:10:00 ERROR first"] * 20
    lines += ["2026-12-27 14:40:00 ERROR second"] * 30
    log.write_text("\n".join(lines))
    assert run(log, tmp_path, "r.html") == 0
    page = (tmp_path / "r.html").read_text(encoding="utf-8")
    assert "Errors jumped between 2026-12-27 14:40" in page
    assert "<h2>Error spikes</h2>" in page
    assert "2026-12-27 14:10" in page
    tags(tmp_path / "r.html")
