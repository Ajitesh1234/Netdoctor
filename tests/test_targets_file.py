"""Lists of targets from a file or a pipe, and one result per line."""

from __future__ import annotations

import io
import json
import sys

import pytest

from netdoctor import cli
from netdoctor.target import TargetError, read_target_list

FAST = ["--no-icmp", "--no-dns-compare", "--no-reference", "--timeout", "6", "--samples", "1"]


def lines(text):
    return [json.loads(line) for line in text.split("\n") if line]


def test_a_list_has_one_target_per_line(tmp_path):
    path = tmp_path / "hosts.txt"
    path.write_text("# web\nexample.test\n\n  ssh://host.test   # jump box\nhttps://a.test/page#top\n", "utf-8")
    assert read_target_list(str(path)) == ["example.test", "ssh://host.test", "https://a.test/page#top"]


def test_a_list_saved_by_powershell_redirect_is_readable(tmp_path):
    path = tmp_path / "hosts.txt"
    path.write_text("example.test\r\nother.test\r\n", "utf-16")
    assert read_target_list(str(path)) == ["example.test", "other.test"]


def test_a_dash_reads_the_pipe(monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"a.test\nb.test\n")))
    assert read_target_list("-") == ["a.test", "b.test"]


@pytest.mark.parametrize("content", [b"\xff\x00\x81 not text", b"x.test\n" * 200_000])
def test_a_file_that_is_not_a_target_list_is_refused(tmp_path, content):
    path = tmp_path / "hosts.txt"
    path.write_bytes(content)
    with pytest.raises(TargetError):
        read_target_list(str(path))


def test_every_listed_target_is_checked(tmp_path, http_server, capsys):
    path = tmp_path / "hosts.txt"
    path.write_text(f"http://127.0.0.1:{http_server}/ok\nhttp://127.0.0.1:{http_server}/gone\n", "utf-8")
    cli.main(["-iL", str(path), f"http://127.0.0.1:{http_server}/boom", "--json", *FAST])
    seen = [r["target"].rsplit("/", 1)[1] for r in json.loads(capsys.readouterr().out)["reports"]]
    assert seen == ["boom", "ok", "gone"]


def test_an_empty_list_checks_nothing_not_something_else(tmp_path, capsys):
    path = tmp_path / "hosts.txt"
    path.write_text("# nothing yet\n", "utf-8")
    config = tmp_path / "c.toml"
    config.write_text('targets = ["example.test"]\n', "utf-8")
    pytest.importorskip("tomllib" if sys.version_info >= (3, 11) else "tomli")
    with pytest.raises(SystemExit) as stop:
        cli.main(["--config", str(config), "--targets-file", str(path), *FAST])
    assert stop.value.code == 2


def test_a_missing_list_is_a_usage_error(tmp_path, capsys):
    assert cli.main(["--targets-file", str(tmp_path / "nope.txt"), *FAST]) == 2
    assert "nope.txt" in capsys.readouterr().err


def test_json_lines_have_one_report_each(http_server, capsys):
    url = f"http://127.0.0.1:{http_server}"
    assert cli.main([f"{url}/ok", f"{url}/boom", "-f", "jsonl", *FAST]) == 3
    got = lines(capsys.readouterr().out)
    assert sorted(r["target"].rsplit("/", 1)[1] for r in got) == ["boom", "ok"]
    assert all(r["schema_version"] == 1 and r["tool_version"] and r["status"] for r in got)


def test_json_lines_can_go_to_a_file_and_be_a_baseline(tmp_path, http_server, capsys):
    out = str(tmp_path / "base.jsonl")
    url = f"http://127.0.0.1:{http_server}/ok"
    cli.main([url, "-f", "jsonl", "-o", out, *FAST])
    capsys.readouterr()
    assert cli.main([url, "-f", "jsonl", "--baseline", out, "--fail-on", "worse", *FAST]) == 0
    (row,) = lines(capsys.readouterr().out)
    assert row["changes"] == []


def test_json_lines_are_written_as_results_arrive(http_server, monkeypatch):
    written = []
    monkeypatch.setattr(cli, "_write_stdout", written.append)
    url = f"http://127.0.0.1:{http_server}/ok"
    cli.main([url, url + "?2", "-f", "jsonl", *FAST])
    assert len(written) == 2  # one write per finished target, not one at the end
    assert all(chunk.endswith("\n") and chunk.count("\n") == 1 and chunk.isascii() for chunk in written)
